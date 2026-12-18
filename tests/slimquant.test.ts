import assert from 'node:assert/strict';
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test, { after } from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import {
  analyzeAsset,
  applyDeterministicLaws,
  assertContainedDbPath,
  assertNonAdvisoryText,
  assertSafePublicHttpsUrl,
  auditProposal,
  buildOfflineProposal,
  buildVerifiedFactPack,
  canonicalJsonStringify,
  checkKillSwitchActive,
  computeIndicators,
  computeRsiSeries,
  DEFAULT_MANDATE,
  evaluateMacroEnvironment,
  EvidenceIndexer,
  fetchDailyBars,
  formatDisplayPrice,
  generatePineScript,
  generateProposal,
  inferAssetClass,
  isPrivateOrReservedIp,
  QuantLedger,
  redactSecretsDeep,
  redactSecretsString,
  roundPriceAdaptive,
  runBenchmarkSuite,
  runCli,
  runPurgedWalkForward,
  safeFetchHttps,
  scanWatchlist,
  SLIMQUANT_VERSION,
  type OhlcvBar
} from '../src/index.js';
import { createConcurrencyGate } from '../src/mcp-server.js';
import { isOnlineLlmDisabled } from '../src/adversarial.js';

// Isolate entire automated test suite from any host ~/.slimquant ledger, KILL sentinel file, or opt-in LLM lock
const PREV_TEST_DATA_DIR = process.env.SLIMQUANT_DATA_DIR;
const PREV_TEST_ALLOW_ONLINE_LLM = process.env.SLIMQUANT_ALLOW_ONLINE_LLM;
const SUITE_SANDBOX_DATA_DIR = mkdtempSync(join(tmpdir(), 'sq-suite-sandbox-'));
process.env.SLIMQUANT_DATA_DIR = SUITE_SANDBOX_DATA_DIR;
process.env.SLIMQUANT_ALLOW_ONLINE_LLM = '1';

after(() => {
  if (PREV_TEST_DATA_DIR === undefined) delete process.env.SLIMQUANT_DATA_DIR;
  else process.env.SLIMQUANT_DATA_DIR = PREV_TEST_DATA_DIR;
  if (PREV_TEST_ALLOW_ONLINE_LLM === undefined) delete process.env.SLIMQUANT_ALLOW_ONLINE_LLM;
  else process.env.SLIMQUANT_ALLOW_ONLINE_LLM = PREV_TEST_ALLOW_ONLINE_LLM;
  rmSync(SUITE_SANDBOX_DATA_DIR, { recursive: true, force: true, maxRetries: 6, retryDelay: 50 });
});

function makeTrendingBars(
  count = 360,
  opts: { endMs?: number; startPrice?: number; trendStep?: number; cycleAmp?: number; volScale?: number } = {}
): OhlcvBar[] {
  const endMs = opts.endMs ?? Date.UTC(2026, 4, 15);
  const startPrice = opts.startPrice ?? 100;
  const trendStep = opts.trendStep ?? 0.0022;
  const cycleAmp = opts.cycleAmp ?? 0.012;
  const volScale = opts.volScale ?? 2_500_000;
  const bars: OhlcvBar[] = [];
  let price = startPrice;

  const closeFloor = Math.min(5, startPrice * 0.05);
  const lowFloor = Math.min(1, startPrice * 0.01);

  for (let i = 0; i < count; i += 1) {
    const wave = Math.sin(i / 18) * cycleAmp;
    const open = price;
    const lateBoost = i > count - 45 ? 0.004 : 0;
    const ret = trendStep + wave + lateBoost;
    const close = Math.max(closeFloor, open * (1 + ret));
    const range = Math.max(Math.abs(close - open) * 1.4, open * 0.014);
    const high = Math.max(open, close) + range * 0.35;
    const low = Math.max(lowFloor, Math.min(open, close) - range * 0.35);
    const dayMs = endMs - (count - 1 - i) * 86_400_000;
    bars.push({
      date: new Date(dayMs).toISOString().slice(0, 10),
      open: roundPriceAdaptive(open),
      high: roundPriceAdaptive(high),
      low: roundPriceAdaptive(low),
      close: roundPriceAdaptive(close),
      volume: volScale
    });
    price = close;
  }
  return bars;
}

function makeFlatBars(count = 260, endMs = Date.UTC(2026, 4, 15)): OhlcvBar[] {
  const bars: OhlcvBar[] = [];
  for (let i = 0; i < count; i += 1) {
    const dayMs = endMs - (count - 1 - i) * 86_400_000;
    const wiggle = i % 2 === 0 ? 0.02 : -0.02;
    const p = 100 + wiggle;
    bars.push({
      date: new Date(dayMs).toISOString().slice(0, 10),
      open: p,
      high: p + 0.5,
      low: p - 0.5,
      close: p,
      volume: 1_500_000
    });
  }
  return bars;
}

test('redactSecretsString masks API keys, 35-char GCP keys, assigned broker secrets, PEM, and URLs', () => {
  const sample = [
    'openai=sk-proj-abc12345678901234567890',
    'anthropic=sk-ant-api03-secretvalue123456',
    'gcp=AIzaSyDummyKey1234567890123456789012345',
    'APCA-API-SECRET-KEY=AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd',
    '{"x-api-key":"jsonQuotedSecretValue987654321"}',
    'gh=ghp_1234567890abcdef1234567890abcdef1234',
    'aws=AKIAIOSFODNN7EXAMPLE',
    'npm=npm_abcdef1234567890abcdef1234567890',
    'url=https://user:supersecretpass@example.com/path',
    'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.signature123',
    '-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhki\n-----END PRIVATE KEY-----'
  ].join('\n');

  const redacted = redactSecretsString(sample);
  assert.doesNotMatch(redacted, /sk-proj-abc123/);
  assert.doesNotMatch(redacted, /sk-ant-api03/);
  assert.doesNotMatch(redacted, /AIzaSyDummyKey/);
  assert.doesNotMatch(redacted, /AbCdEfGhIjKlMnOpQrSt/);
  assert.doesNotMatch(redacted, /jsonQuotedSecretValue/);
  assert.doesNotMatch(redacted, /ghp_123456/);
  assert.doesNotMatch(redacted, /AKIAIOSFODNN7EXAMPLE/);
  assert.doesNotMatch(redacted, /npm_abcdef/);
  assert.doesNotMatch(redacted, /supersecretpass/);
  assert.doesNotMatch(redacted, /eyJhbGci/);
  assert.doesNotMatch(redacted, /MIIBVQIBADANBgkqhki/);
  assert.match(redacted, /\[REDACTED/);
});

test('SSRF firewall blocks localhost., private ranges, IPv6 discard/doc/NAT64/mapped, and HTTP URLs', async () => {
  assert.equal(isPrivateOrReservedIp('127.0.0.1'), true);
  assert.equal(isPrivateOrReservedIp('10.12.0.5'), true);
  assert.equal(isPrivateOrReservedIp('169.254.169.254'), true);
  assert.equal(isPrivateOrReservedIp('::1'), true);
  assert.equal(isPrivateOrReservedIp('::ffff:127.0.0.1'), true);
  assert.equal(isPrivateOrReservedIp('64:ff9b::10.0.0.1'), true);
  assert.equal(isPrivateOrReservedIp('100::1'), true);
  assert.equal(isPrivateOrReservedIp('2001:db8::1'), true);
  assert.equal(isPrivateOrReservedIp('1.1.1.1'), false);

  await assert.rejects(() => assertSafePublicHttpsUrl('https://localhost./test'));
  await assert.rejects(() => assertSafePublicHttpsUrl('https://metadata.google.internal./test'));
  await assert.rejects(() => assertSafePublicHttpsUrl('http://query1.finance.yahoo.com/test'));
  await assert.rejects(() =>
    assertSafePublicHttpsUrl('https://internal.example.com/api', async () => [{ address: '127.0.0.1', family: 4 }])
  );
  const safeUrl = await assertSafePublicHttpsUrl(
    'https://data-api.binance.vision/api/v3/klines',
    async () => [{ address: '13.35.10.20', family: 4 }]
  );
  assert.equal(safeUrl.hostname, 'data-api.binance.vision');
});

test('macro calendar converts 2026 FOMC EDT, detects DST mismatch, and warns after 2027 expiry', () => {
  const preFomc = Date.UTC(2026, 5, 17, 6, 0, 0);
  const macroFomc = evaluateMacroEnvironment(preFomc, 7);
  assert.equal(macroFomc.usEuDstMismatchActive, false);
  const fomcEv = macroFomc.upcomingEvents.find((e) => e.id === 'fomc-2026-06-17');
  assert.ok(fomcEv);
  assert.equal(fomcEv.hoursUntil, 12);
  assert.equal(fomcEv.withinHorizon, true);

  const dstGapMs = Date.UTC(2026, 2, 12, 15, 0, 0);
  const macroDst = evaluateMacroEnvironment(dstGapMs, 7);
  assert.equal(macroDst.usEuDstMismatchActive, true);
  assert.ok(macroDst.dstNotice);

  const expiredMacro = evaluateMacroEnvironment(Date.UTC(2028, 1, 15, 12, 0, 0), 7);
  assert.ok(expiredMacro.unpaidMacroRisks.some((r) => r.includes('2026-2027 only')));
});

test('Binance and Yahoo fetchDailyBars filter unclosed intraday bars', async () => {
  const nowMs = Date.UTC(2026, 4, 15, 16, 0, 0);
  const closedCloseTime = Date.UTC(2026, 4, 14, 23, 59, 59, 999);
  const openCloseTime = Date.UTC(2026, 4, 15, 23, 59, 59, 999);

  const mockRows = [
    [closedCloseTime - 86_399_999, '60000', '61000', '59500', '60500', '1000', closedCloseTime],
    [openCloseTime - 86_399_999, '60500', '60600', '60400', '60450', '5', openCloseTime]
  ];

  const fetched = await fetchDailyBars('BTCUSDT', {
    nowUtcMs: nowMs,
    lookupFn: async () => [{ address: '13.35.10.20', family: 4 }],
    fetchImpl: async () => new Response(JSON.stringify(mockRows), { status: 200 })
  });

  assert.equal(fetched.bars.length, 1);
  assert.equal(fetched.bars[0]?.date, '2026-05-14');

  const regStart = Math.floor(Date.UTC(2026, 4, 15, 13, 30, 0) / 1000);
  const regEnd = Math.floor(Date.UTC(2026, 4, 15, 20, 0, 0) / 1000);
  const prevDayOpen = Math.floor(Date.UTC(2026, 4, 14, 13, 30, 0) / 1000);
  const yahooMock = {
    chart: {
      result: [
        {
          meta: { currentTradingPeriod: { regular: { start: regStart, end: regEnd } } },
          timestamp: [prevDayOpen, regStart],
          indicators: {
            quote: [
              {
                open: [210, 212],
                high: [215, 213],
                low: [209, 211],
                close: [214, 212.5],
                volume: [10_000_000, 900_000]
              }
            ]
          }
        }
      ]
    }
  };
  const yFetched = await fetchDailyBars('AAPL', {
    nowUtcMs: nowMs,
    lookupFn: async () => [{ address: '13.35.10.20', family: 4 }],
    fetchImpl: async () => new Response(JSON.stringify(yahooMock), { status: 200 })
  });
  assert.equal(yFetched.bars.length, 1);
  assert.equal(yFetched.bars[0]?.date, '2026-05-14');
});

test('walk-forward fixes Beta(0.48) prior, enforces strict IS ranking and continuous purged OOS', () => {
  const flatBars = makeFlatBars(260);
  const flatRes = runPurgedWalkForward(flatBars);
  // Zero OOS trades must anchor cleanly to Beta prior mean = 0.48 (not 0.24!)
  assert.equal(flatRes.best.oosTrades, 0);
  assert.equal(flatRes.best.baselinePWin, 0.48);

  const bars = makeTrendingBars(380);
  const res = runPurgedWalkForward(bars, {}, 'EQUITY');
  assert.equal(res.best.embargoSatisfied, true);
  assert.ok(res.best.embargoBars >= 50);

  // Best strategy rank strictly follows IS Sharpe (highest inSampleSharpe among >=5 IS trade strats)
  const eligible = res.all.filter((s) => s.inSampleTrades >= 5).sort((a, b) => b.inSampleSharpe - a.inSampleSharpe);
  if (eligible.length > 0) {
    assert.equal(res.best.strategy, eligible[0]?.strategy);
  }

  const violated = runPurgedWalkForward(bars, { lookbackBars: 50, holdBars: 10, embargoBars: 12 });
  assert.equal(violated.best.embargoSatisfied, false);
  const ind = computeIndicators('SPY', 'EQUITY', 'test', bars, Date.UTC(2026, 4, 15));
  const fp = buildVerifiedFactPack({
    indicators: ind,
    bestStrategy: violated.best,
    allStrategies: violated.all,
    macro: evaluateMacroEnvironment(Date.UTC(2026, 4, 15), 7),
    evidenceSnippets: [],
    historicalCalibration: {
      totalVerdicts: 0,
      resolvedCount: 0,
      expiredCount: 0,
      wins: 0,
      losses: 0,
      hitRate: null,
      meanPredictedPWin: null,
      brierScore: null,
      calibrationBias: 0,
      shrinkageFactor: 1,
      consecutiveLosses: 0,
      todayRealizedLossPct: 0,
      todayFallbackLossR: 0,
      todayRealizedLossR: 0,
      lastLossUtc: null,
      ledgerChainValid: true,
      ledgerEntries: 0,
      ledgerHeadSha256: '0'.repeat(64)
    }
  });
  const checked = applyDeterministicLaws(fp, {
    mode: 'offline',
    model: 'test',
    decision: 'long',
    entry: ind.lastClose,
    stop: ind.lastClose * 0.96,
    target: ind.lastClose * 1.08,
    pWin: 0.6,
    thesis: 'Test trending equity thesis.',
    edge: 'Test breakout expectancy.',
    otherSide: 'Volatility contraction risk.',
    invalidation: 'Close below structural stop.',
    paidRisks: [],
    unpaidRisks: [],
    inputTokens: 0,
    outputTokens: 0,
    estimatedCostUsd: 0
  });
  assert.equal(checked.verdict, 'NO-GO');
  assert.equal(checked.laws.find((l) => l.id === 'embargo_leak')?.status, 'FAIL');
});

test('Futures pointValue scales contract risk, enforces integer contracts, and marks FAIL on undersized gap_tail', async () => {
  const nowMs = Date.UTC(2026, 4, 14, 14, 0, 0); // Weekday outside CME 17:00 ET maintenance
  const bars = makeTrendingBars(380, {
    endMs: nowMs - 86_400_000,
    startPrice: 1200,
    trendStep: 0.0008,
    cycleAmp: 0.008,
    volScale: 500_000
  });
  const ind = computeIndicators('ES', 'FUTURES', 'override', bars, nowMs, 50);
  const atr = ind.atr14 ?? 20;

  // Sufficient capital ($500,000) for ES (50x multiplier) passes risk laws unambiguously (no conditional skip!)
  const approvedEs = await auditProposal({
    symbol: 'ES',
    decision: 'long',
    entry: ind.lastClose,
    stop: Number((ind.lastClose - 1.0 * atr).toFixed(2)),
    target: Number((ind.lastClose + 2.5 * atr).toFixed(2)),
    pWin: 0.65,
    thesis: 'ES futures institutional uptrend setup.',
    edge: 'Low-volatility pullback after breakout.',
    otherSide: 'Systematic hedger selling above prior balance.',
    invalidation: 'Break below 1.0 ATR stop.',
    barsOverride: bars,
    nowUtcMs: nowMs,
    mandate: { capitalUsd: 500_000 },
    persist: false
  });
  assert.equal(approvedEs.factpack.indicators.pointValue, 50);
  assert.notEqual(approvedEs.verdict, 'NO-GO');
  assert.ok(approvedEs.sizing);
  assert.equal(approvedEs.sizing.pointValue, 50);
  assert.equal(Number.isInteger(approvedEs.sizing.quantity), true);
  assert.ok(approvedEs.sizing.quantity >= 1);
  assert.ok(approvedEs.sizing.riskUsd <= 500_000 * 0.01 + 0.01);
  assert.equal(approvedEs.sizing.riskPerContractUsd, Number((approvedEs.sizing.riskPerUnit * 50).toFixed(4)));

  // Tiny capital ($5,000) on ES -> Law #20 gap_tail MUST explicitly mark FAIL (zero 0-FAIL NO-GO contradiction)
  const tinyCapEs = await auditProposal({
    symbol: 'ES',
    decision: 'long',
    entry: ind.lastClose,
    stop: Number((ind.lastClose - 1.0 * atr).toFixed(2)),
    target: Number((ind.lastClose + 2.5 * atr).toFixed(2)),
    pWin: 0.65,
    thesis: 'ES futures undersized test.',
    edge: 'Momentum setup.',
    otherSide: 'Short liquidity flow.',
    invalidation: 'Break below stop.',
    barsOverride: bars,
    nowUtcMs: nowMs,
    mandate: { capitalUsd: 5_000 },
    persist: false
  });
  assert.equal(tinyCapEs.verdict, 'NO-GO');
  assert.equal(tinyCapEs.laws.find((l) => l.id === 'gap_tail')?.status, 'FAIL');
});

test('Law #2 non_advisory logs NO-GO on mocked LLM violations (incl paidRisks) and daily loss breaker works', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sq-laws-'));
  const dbPath = join(dir, 'ledger.sqlite');
  const nowMs = Date.UTC(2026, 4, 14, 15, 0, 0);
  const bars = makeTrendingBars(380, { endMs: nowMs - 86_400_000 });

  try {
    const ledger = new QuantLedger({ dbPath });
    const v = await analyzeAsset({
      symbol: 'AAPL',
      provider: 'offline',
      barsOverride: bars,
      nowUtcMs: nowMs,
      mandate: { killSwitchPath: join(dir, 'KILL') },
      ledger
    });

    // Mock Gemini emitting banned advisory phrase inside paidRisks[]
    const proposal = await generateProposal(v.factpack, {
      provider: 'gemini',
      apiKey: 'AIzaSyDummyKey1234567890123456789012345',
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            candidates: [
              {
                content: {
                  parts: [
                    {
                      text: JSON.stringify({
                        decision: 'long',
                        entry: v.factpack.indicators.lastClose,
                        stop: v.factpack.indicators.lastClose * 0.96,
                        target: v.factpack.indicators.lastClose * 1.1,
                        pWin: 0.6,
                        thesis: 'Clean uptrend structure.',
                        edge: 'SMA breakout momentum.',
                        otherSide: 'Macro tightening risk.',
                        invalidation: 'Close below stop.',
                        paidRisks: ['This is FREE MONEY on breakout'],
                        unpaidRisks: []
                      })
                    }
                  ]
                }
              }
            ],
            usageMetadata: { promptTokenCount: 300, candidatesTokenCount: 90 }
          }),
          { status: 200 }
        )
    });

    const lawCheck = applyDeterministicLaws(v.factpack, proposal, { ...DEFAULT_MANDATE, killSwitchPath: join(dir, 'KILL') }, nowMs);
    assert.equal(lawCheck.verdict, 'NO-GO');
    assert.equal(lawCheck.laws.find((l) => l.id === 'non_advisory')?.status, 'FAIL');

    // Verify daily loss circuit breaker (2 losses today = 2.0R >= maxDailyLossPct 2.0%)
    const todayDate = new Date(nowMs).toISOString().slice(0, 10);
    for (let i = 0; i < 2; i += 1) {
      ledger.recordResolvedOutcomeForTest({
        id: `today-loss-${i}`,
        createdUtc: `${todayDate}T08:00:00Z`,
        resolvedUtc: `${todayDate}T12:00:00Z`,
        symbol: 'AAPL',
        decision: 'long',
        pWinCalibrated: 0.55,
        outcome: 0,
        realizedR: -1
      });
    }
    const calToday = ledger.getCalibrationSummary(nowMs);
    assert.equal(calToday.todayRealizedLossR, 2);
    const halted = applyDeterministicLaws(
      { ...v.factpack, historicalCalibration: calToday },
      { ...v.proposal, decision: 'long', entry: v.factpack.indicators.lastClose, stop: v.factpack.indicators.lastClose * 0.95, target: v.factpack.indicators.lastClose * 1.1 },
      { ...DEFAULT_MANDATE, killSwitchPath: join(dir, 'KILL') },
      nowMs
    );
    assert.equal(halted.verdict, 'NO-GO');
    assert.equal(halted.laws.find((l) => l.id === 'cooloff_streak')?.status, 'FAIL');
    ledger.close();
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 6, retryDelay: 50 });
  }
});

test('QuantLedger requires entry fill before resolution, expires unfilled setups, and detects tampering', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sq-ledger-'));
  const dbPath = join(dir, 'ledger.sqlite');
  const jsonlPath = join(dir, 'verdicts_ledger.jsonl');

  try {
    // Path containment enforcement
    assert.throws(() => assertContainedDbPath('../escape.sqlite', dir), /Security error/);
    assert.throws(() => assertContainedDbPath('/etc/passwd', dir), /Security error/);

    const ledger = new QuantLedger({ dbPath, jsonlPath });
    const nowMs = Date.UTC(2026, 4, 10, 15, 0, 0);
    const bars = makeTrendingBars(360, { endMs: nowMs - 86_400_000 });
    const base = await analyzeAsset({
      symbol: 'SPY',
      provider: 'offline',
      barsOverride: bars,
      nowUtcMs: nowMs,
      ledger,
      persist: false
    });

    // 1. Unfilled limit order created 40 days earlier expires inside historical bar loop (>30d),
    // while recent Day-1 order hitting both stop & target1 resolves conservatively as -1R loss.
    ledger.recordVerdict({
      ...base,
      id: 'sq-unfilled-gap',
      createdUtc: '2026-04-01T15:00:00Z',
      verdict: 'GO',
      decision: 'long',
      entry: 100,
      stop: 95,
      target1: 110,
      target2: 115,
      pWinRaw: 0.7,
      pWinCalibrated: 0.65
    });

    ledger.recordVerdict({
      ...base,
      id: 'sq-samebar-test',
      createdUtc: '2026-05-10T15:00:00Z',
      verdict: 'GO',
      decision: 'long',
      entry: 100,
      stop: 95,
      target1: 110,
      target2: 115,
      pWinRaw: 0.85,
      pWinCalibrated: 0.8
    });

    const resolved = await ledger.resolveOpenVerdicts(
      async () => [{ date: '2026-05-11', open: 102, high: 112, low: 94, close: 105, volume: 1_000_000 }],
      '2026-05-15T15:00:00Z'
    );
    assert.equal(resolved.resolvedNow, 1);
    assert.equal(resolved.expiredNow, 1);
    const expired40d = ledger.listVerdicts(10).find((r) => r.id === 'sq-unfilled-gap');
    assert.equal(expired40d?.status, 'EXPIRED');
    assert.equal(expired40d?.resolvedReason, 'unfilled_entry_expired');
    const sameBarRow = ledger.listVerdicts(10).find((r) => r.id === 'sq-samebar-test');
    assert.equal(sameBarRow?.status, 'RESOLVED');
    assert.equal(sameBarRow?.outcome, 0);
    assert.equal(sameBarRow?.realizedR, -1);
    assert.equal(sameBarRow?.resolvedReason, 'same_bar_stop_and_target_conservative_loss');

    // Add isolated unfilled order test -> gap up bars (Mar 2 through May 14) never touch entry=100 -> expires after >30d
    ledger.recordVerdict({
      ...base,
      id: 'sq-gap-never-fills',
      createdUtc: '2026-03-01T15:00:00Z',
      verdict: 'GO',
      decision: 'long',
      entry: 100,
      stop: 95,
      target1: 110,
      target2: 115
    });
    // Stale bar cache ending 2026-03-10 MUST NOT falsely expire when resolved on 2026-05-15
    const staleRes = await ledger.resolveOpenVerdicts(
      async () => [{ date: '2026-03-10', open: 103, high: 115, low: 102, close: 114, volume: 1_000_000 }],
      '2026-05-15T15:00:00Z'
    );
    assert.equal(staleRes.expiredNow, 0);
    assert.equal(ledger.listVerdicts(10).find((r) => r.id === 'sq-gap-never-fills')?.status, 'OPEN');

    const expOut = await ledger.resolveOpenVerdicts(
      async () => [
        { date: '2026-03-02', open: 103, high: 115, low: 102, close: 114, volume: 1_000_000 },
        { date: '2026-05-14', open: 104, high: 116, low: 103, close: 115, volume: 1_000_000 }
      ],
      '2026-05-15T15:00:00Z'
    );
    assert.equal(expOut.expiredNow, 1);
    const expiredRow = ledger.listVerdicts(10).find((r) => r.id === 'sq-gap-never-fills');
    assert.equal(expiredRow?.status, 'EXPIRED');
    ledger.close();

    // Tamper 1 line in JSONL -> verification must detect mismatch against SQLite hash chain
    const rawJsonl = readFileSync(jsonlPath, 'utf8');
    writeFileSync(jsonlPath, rawJsonl.replace('sq-samebar-test', 'sq-tampered-id'), 'utf8');
    const tampered = new QuantLedger({ dbPath, jsonlPath });
    assert.equal(tampered.verifyLedgerChain().valid, false);
    assert.match(tampered.verifyLedgerChain().error ?? '', /tamper/i);
    tampered.close();

    // Delete JSONL mirror -> verifyLedgerChain must fail loudly; repairJsonlFromSqlite restores it
    rmSync(jsonlPath);
    const missingMirror = new QuantLedger({ dbPath, jsonlPath });
    assert.equal(missingMirror.verifyLedgerChain().valid, false);
    assert.match(missingMirror.verifyLedgerChain().error ?? '', /missing/i);
    const rebuiltCount = missingMirror.repairJsonlFromSqlite();
    assert.ok(rebuiltCount > 0);
    assert.equal(missingMirror.verifyLedgerChain().valid, true);
    missingMirror.close();

    // Direct tampering of SQLite `verdicts` main table (leaving ledger_chain untouched) MUST be caught (H2)!
    const rawDb = new DatabaseSync(dbPath);
    rawDb.prepare("UPDATE verdicts SET outcome = 1, realized_r = 3 WHERE id = 'sq-samebar-test'").run();
    rawDb.close();
    const verdictTampered = new QuantLedger({ dbPath, jsonlPath });
    try {
      const crossCheck = verdictTampered.verifyLedgerChain();
      assert.equal(crossCheck.valid, false);
      assert.match(crossCheck.error ?? '', /verdicts table tampered/i);
    } finally {
      verdictTampered.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 6, retryDelay: 50 });
  }
});

test('QuantLedger avoids optimistic same-day pullback target1 win and handles overnight gap past stop', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sq-fill-gap-'));
  const dbPath = join(dir, 'ledger.sqlite');
  const ledger = new QuantLedger({ dbPath });
  try {
    const nowMs = Date.UTC(2026, 4, 10, 15, 0, 0);
    const bars = makeTrendingBars(360, { endMs: nowMs - 86_400_000 });
    const base = await analyzeAsset({
      symbol: 'SPY',
      provider: 'offline',
      barsOverride: bars,
      nowUtcMs: nowMs,
      ledger,
      persist: false
    });

    // Intrabar fill (open=102 > entry=100, low=98 touches entry, high=112 touches target1 without hitting stop=95):
    // MUST NOT credit same-day target win; waits until next bar resolves!
    ledger.recordVerdict({
      ...base,
      id: 'sq-no-optimistic-same-day',
      createdUtc: '2026-05-10T15:00:00Z',
      verdict: 'GO',
      decision: 'long',
      entry: 100,
      stop: 95,
      target1: 110,
      target2: 115
    });
    const r1 = await ledger.resolveOpenVerdicts(
      async () => [{ date: '2026-05-11', open: 102, high: 112, low: 98, close: 109, volume: 1_000_000 }],
      '2026-05-12T15:00:00Z'
    );
    assert.equal(r1.resolvedNow, 0);

    // Unfilled order opening ALREADY past stop on Day 1 is invalidated before fill -> EXPIRED (H3)!
    ledger.recordVerdict({
      ...base,
      id: 'sq-gap-past-stop',
      createdUtc: '2026-05-10T15:00:00Z',
      verdict: 'GO',
      decision: 'long',
      entry: 100,
      stop: 95,
      target1: 110,
      target2: 115
    });

    // Multi-day held position (filled on Day 1) gapping past stop on Day 2 computes real overnight gap loss (-2R)
    ledger.recordVerdict({
      ...base,
      id: 'sq-held-nextday-gap-stop',
      createdUtc: '2026-05-08T15:00:00Z',
      verdict: 'GO',
      decision: 'long',
      entry: 100,
      stop: 95,
      target1: 110,
      target2: 115
    });

    await ledger.resolveOpenVerdicts(
      async () => [
        { date: '2026-05-09', open: 101, high: 103, low: 99, close: 101, volume: 1_000_000 },
        { date: '2026-05-11', open: 90, high: 93, low: 89, close: 91, volume: 1_000_000 }
      ],
      '2026-05-12T15:00:00Z'
    );
    const gapRow = ledger.listVerdicts(10).find((r) => r.id === 'sq-gap-past-stop');
    assert.equal(gapRow?.status, 'EXPIRED');
    assert.equal(gapRow?.resolvedReason, 'setup_invalidated_before_fill');

    const heldGapRow = ledger.listVerdicts(10).find((r) => r.id === 'sq-held-nextday-gap-stop');
    assert.equal(heldGapRow?.status, 'RESOLVED');
    assert.equal(heldGapRow?.outcome, 0);
    assert.equal(heldGapRow?.realizedR, -2);
    assert.equal(heldGapRow?.resolvedReason, 'overnight_gap_past_stop');

    // Gap-through-entry below entry=100 (open=97, high=98, low=94) DOES fill limit buy & stop out (-1R)!
    ledger.recordVerdict({
      ...base,
      id: 'sq-gap-through-entry-stop',
      createdUtc: '2026-05-11T15:00:00Z',
      verdict: 'GO',
      decision: 'long',
      entry: 100,
      stop: 95,
      target1: 110,
      target2: 115
    });
    await ledger.resolveOpenVerdicts(
      async () => [{ date: '2026-05-12', open: 97, high: 98, low: 94, close: 96, volume: 1_000_000 }],
      '2026-05-13T15:00:00Z'
    );
    const gapEntryRow = ledger.listVerdicts(10).find((r) => r.id === 'sq-gap-through-entry-stop');
    assert.equal(gapEntryRow?.status, 'RESOLVED');
    assert.equal(gapEntryRow?.outcome, 0);
    assert.equal(gapEntryRow?.realizedR, -1);
  } finally {
    try {
      ledger.close();
    } catch {
      // ignore if already closed
    }
    rmSync(dir, { recursive: true, force: true, maxRetries: 6, retryDelay: 50 });
  }
});

test('auditProposal audits external proposals cleanly and unifies target1/target2 labels in Pine and report', async () => {
  const nowMs = Date.UTC(2026, 4, 15, 16, 0, 0);
  const bars = makeTrendingBars(360, { endMs: nowMs - 86_400_000 });
  const ind = computeIndicators('NVDA', 'EQUITY', 'override', bars, nowMs);
  const atr = ind.atr14 ?? 2;

  const audited = await auditProposal({
    symbol: 'NVDA',
    decision: 'long',
    entry: ind.lastClose,
    stop: Number((ind.lastClose - 1.5 * atr).toFixed(2)),
    target: Number((ind.lastClose + 3.0 * atr).toFixed(2)),
    pWin: 0.62,
    thesis: 'External momentum desk breakout above quarterly balance area.',
    // Deliberately include multiple decimal numbers in one sentence to verify Law #10 does not split decimals
    edge: 'Captures 1.5x ATR risk against 2.0R breakout at 0.58 win rate and 1.25 vol ratio.',
    otherSide: 'Systematic gamma hedgers selling into prior highs.',
    invalidation: 'Close below 1.5 ATR swing support.',
    sourceAgent: 'external-quant-desk',
    barsOverride: bars,
    nowUtcMs: nowMs,
    persist: false
  });

  assert.equal(audited.proposal.mode, 'external');
  assert.equal(audited.laws.find((l) => l.id === 'edge_concise')?.status, 'PASS');
  assert.ok(audited.verdict === 'GO' || audited.verdict === 'GO SMALLER');

  // Verify 1 single historical loss does NOT deadlock positive EV via small-sample calibrationBias
  const singleLossCal = {
    ...audited.factpack.historicalCalibration,
    resolvedCount: 1,
    wins: 0,
    losses: 1,
    hitRate: 0,
    meanPredictedPWin: 0.55,
    calibrationBias: 0.55,
    shrinkageFactor: 1
  };
  const afterOneLoss = applyDeterministicLaws(
    { ...audited.factpack, historicalCalibration: singleLossCal },
    audited.proposal,
    { ...DEFAULT_MANDATE, killSwitchPath: join(tmpdir(), 'nonexistent-kill-file') },
    nowMs
  );
  assert.notEqual(afterOneLoss.verdict, 'NO-GO');

  // Verify 1 single historical win does NOT inflate pWinCalibrated above priorAnchored
  const singleWinCal = {
    ...singleLossCal,
    wins: 1,
    losses: 0,
    hitRate: 1,
    calibrationBias: -0.45
  };
  const afterOneWin = applyDeterministicLaws(
    { ...audited.factpack, historicalCalibration: singleWinCal },
    audited.proposal,
    { ...DEFAULT_MANDATE, killSwitchPath: join(tmpdir(), 'nonexistent-kill-file') },
    nowMs
  );
  assert.equal(afterOneWin.pWinCalibrated, audited.pWinCalibrated);
  assert.ok(audited.sizing);
  assert.match(audited.markdownReport, /Primary Target 1 \| .* \(R:R 2\.00\)/);
  assert.match(audited.markdownReport, /Extended Target 2 \(3R Ref\)/);

  const pine = generatePineScript(audited);
  assert.match(pine, /\/\/@version=6/);
  assert.match(pine, /Primary Target \(2\.00R\)/);
  assert.match(pine, /Target 2 \(3R Ref\)/);
});

test('scanWatchlist 0-token pre-gate avoids LLM calls on flat tickers and benchmark suite passes', async () => {
  const nowMs = Date.UTC(2026, 4, 15, 16, 0, 0);
  const flatBars = makeFlatBars(260, nowMs - 86_400_000);
  let llmCalls = 0;

  const scan = await scanWatchlist({
    symbols: ['FLAT1', 'FLAT2'],
    provider: 'gemini',
    apiKey: 'dummy-key',
    barsMapOverride: { FLAT1: flatBars, FLAT2: flatBars },
    nowUtcMs: nowMs,
    persist: false,
    fetchImpl: async () => {
      llmCalls += 1;
      throw new Error('Should not be called on flat tickers');
    }
  });

  assert.equal(scan.scanned, 2);
  assert.equal(scan.preGatedSkipped, 2);
  assert.equal(scan.errors.length, 0);
  assert.equal(llmCalls, 0);
  assert.equal(scan.totalInputTokens, 0);

  // One bad symbol in watchlist must isolate error into errors[] without aborting healthy symbols
  const partialScan = await scanWatchlist({
    symbols: ['FLAT1', 'BADTICKER999'],
    provider: 'offline',
    barsMapOverride: { FLAT1: flatBars },
    nowUtcMs: nowMs,
    persist: false,
    fetchImpl: async () => new Response('not found', { status: 404 }),
    lookupFn: async () => [{ address: '13.35.10.20', family: 4 }]
  });
  assert.equal(partialScan.results.length, 1);
  assert.equal(partialScan.results[0]?.symbol, 'FLAT1');
  assert.equal(partialScan.errors.length, 1);
  assert.equal(partialScan.errors[0]?.symbol, 'BADTICKER999');

  const bench = await runBenchmarkSuite();
  assert.equal(bench.passed, true);
  assert.equal(bench.ledgerChainValid, true);
  assert.equal(bench.assets.length, 3);
});

test('CLI strict flags, doctor real-db check, and real stdio MCP server (5 tools) execute end-to-end', async () => {
  const outLines: string[] = [];
  const errLines: string[] = [];
  const io = {
    stdout: (s: string) => outLines.push(s),
    stderr: (s: string) => errLines.push(s)
  };

  assert.equal(await runCli(['--version'], io), 0);
  assert.equal(outLines[0], SLIMQUANT_VERSION);

  // Unknown misspelled flag must error cleanly instead of silently ignoring
  errLines.length = 0;
  assert.equal(await runCli(['analyze', 'AAPL', '--captial', '1000'], io), 1);
  assert.match(errLines[0] ?? '', /Unknown option "--captial"/);

  // Missing option value before another flag must error cleanly
  errLines.length = 0;
  assert.equal(await runCli(['analyze', 'AAPL', '--provider', '--json'], io), 1);
  assert.match(errLines[0] ?? '', /requires a value/);

  // Invalid numeric / pWin out-of-range in audit CLI must error loudly instead of NaN / clamping
  errLines.length = 0;
  assert.equal(await runCli(['audit', 'AAPL', '--decision', 'long', '--entry', 'abc', '--stop', '95', '--target', '110'], io), 1);
  assert.match(errLines[0] ?? '', /finite number/);

  errLines.length = 0;
  assert.equal(await runCli(['audit', 'AAPL', '--decision', 'long', '--entry', '100', '--stop', '95', '--target', '110', '--pwin', '1.5'], io), 1);
  assert.match(errLines[0] ?? '', /<= 1/);

  // Clean --file JSON validation + dash-prefixed prose check (zero unused dead writes)
  const cliTmp = mkdtempSync(join(tmpdir(), 'sq-cli-audit-'));
  try {
    errLines.length = 0;
    assert.equal(await runCli(['audit', '--thesis', '-2% pullback without file or decision'], io), 1);
    assert.match(errLines[0] ?? '', /Usage: slimquant audit/);

    const proposalPath = join(cliTmp, 'prop.json');
    writeFileSync(
      proposalPath,
      JSON.stringify({
        symbol: 'AAPL',
        decision: 'long',
        entry: 'bad',
        stop: 210,
        target: 240,
        paidRisks: ['GUARANTEED']
      }),
      'utf8'
    );
    errLines.length = 0;
    assert.equal(await runCli(['audit', 'AAPL', '--file', proposalPath], io), 1);
    assert.match(errLines[0] ?? '', /finite number/);
  } finally {
    rmSync(cliTmp, { recursive: true, force: true });
  }

  outLines.length = 0;
  assert.equal(await runCli(['doctor', '--json'], io), 0);
  const doctorJson = JSON.parse(outLines[0] ?? '{}') as { ok: boolean; sqliteOk: boolean; ledgerChainValid: boolean };
  assert.equal(doctorJson.ok, true);
  assert.equal(doctorJson.sqliteOk, true);
  assert.equal(doctorJson.ledgerChainValid, true);

  // Real stdio MCP server child process confined to temp SLIMQUANT_DATA_DIR
  const cliJsPath = resolve('dist', 'src', 'cli.js');
  assert.ok(existsSync(cliJsPath), `Compiled CLI missing at ${cliJsPath}`);

  const tmpDir = mkdtempSync(join(tmpdir(), 'sq-mcp-'));
  const bars = makeTrendingBars(360, { endMs: Date.now() - 86_400_000 });
  const ind = computeIndicators('TESTEQ', 'EQUITY', 'override', bars);
  const atr = ind.atr14 ?? 2;

  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [cliJsPath, 'serve'],
    env: { ...process.env, SLIMQUANT_DATA_DIR: tmpDir },
    stderr: 'pipe'
  });
  const client = new Client({ name: 'slimquant-e2e-test', version: '1.0.0' });

  const readMcpText = (res: Awaited<ReturnType<Client['callTool']>>): string => {
    if (!('content' in res) || !Array.isArray(res.content) || res.content.length === 0) {
      throw new Error('Expected non-empty MCP tool content array');
    }
    const first = res.content[0] as { type?: string; text?: string };
    assert.equal(first.type, 'text');
    return first.text ?? '';
  };

  try {
    await client.connect(transport);
    const listed = await client.listTools();
    const names = listed.tools.map((t) => t.name).sort();
    assert.deepEqual(names, ['analyze_asset', 'audit_proposal', 'export_pine', 'ledger_score', 'scan_watchlist']);

    // Ensure dangerous arbitrary dbPath parameter is not exposed on MCP tool schemas
    for (const t of listed.tools) {
      const props = (t.inputSchema as { properties?: Record<string, unknown> }).properties ?? {};
      assert.equal('dbPath' in props, false, `Tool ${t.name} must not expose arbitrary dbPath`);
    }

    // Test MCP security boundary: caller-supplied bars MUST NOT persist to production disk ledger
    const blockedPersistRes = await client.callTool({
      name: 'analyze_asset',
      arguments: { symbol: 'TESTEQ', provider: 'offline', bars, persist: true }
    });
    assert.equal(blockedPersistRes.isError, true);
    assert.match(readMcpText(blockedPersistRes), /Cannot persist/);

    // Invalid calendar date (2026-02-31) MUST be rejected by MCP BarSchema
    const invalidDateRes = await client.callTool({
      name: 'analyze_asset',
      arguments: {
        symbol: 'TESTEQ',
        provider: 'offline',
        bars: [{ ...bars[0]!, date: '2026-02-31' }, ...bars.slice(1)],
        persist: false
      }
    });
    assert.equal(invalidDateRes.isError, true);

    const analyzeRes = await client.callTool({
      name: 'analyze_asset',
      arguments: { symbol: 'TESTEQ', provider: 'offline', bars, persist: false }
    });
    const analyzeObj = JSON.parse(readMcpText(analyzeRes)) as { symbol: string; laws: unknown[]; compactEstimatedTokens: number };
    assert.equal(analyzeObj.symbol, 'TESTEQ');
    assert.equal(analyzeObj.laws.length, 20);
    assert.ok(analyzeObj.compactEstimatedTokens > 50);

    // Traditional Chinese prose passes Unicode isSubstantiveText + audit_proposal defaults persist=false safely
    const auditRes = await client.callTool({
      name: 'audit_proposal',
      arguments: {
        symbol: 'TESTEQ',
        decision: 'long',
        entry: ind.lastClose,
        stop: Number((ind.lastClose - 1.5 * atr).toFixed(2)),
        target: Number((ind.lastClose + 3.0 * atr).toFixed(2)),
        pWin: 0.62,
        thesis: '突破五十日均線且量能延續，屬於順勢擴張結構。',
        edge: '波動壓縮後放量突破，維持二倍風險報酬比優勢。',
        otherSide: '短線獲利了結賣壓與前高套牢供給調節。',
        invalidation: '日線收盤跌破一點五倍真實波幅止損位。',
        bars
      }
    });
    const auditObj = JSON.parse(readMcpText(auditRes)) as { proposal: { mode: string }; laws: unknown[]; verdict: string };
    assert.equal(auditObj.proposal.mode, 'external');
    assert.equal(auditObj.laws.length, 20);
    assert.notEqual(auditObj.verdict, 'NO-GO');

    const pineRes = await client.callTool({
      name: 'export_pine',
      arguments: { symbol: 'TESTEQ', bars }
    });
    assert.match(readMcpText(pineRes), /\/\/@version=6/);

    // Seed disk ledger in tmpDir so ledger_score and H1 daily-loss breaker are exercised end-to-end over stdio MCP
    const seedLedger = new QuantLedger({ dbPath: join(tmpDir, 'ledger.sqlite') });
    const seedNowMs = Date.now();
    const seedCreatedUtc = new Date(seedNowMs - 4 * 3_600_000).toISOString().replace('.000Z', 'Z');
    const seedResolvedUtc = new Date(seedNowMs - 3_600_000).toISOString().replace('.000Z', 'Z');
    for (let i = 0; i < 2; i += 1) {
      seedLedger.recordResolvedOutcomeForTest({
        id: `mcp-seed-loss-${i}`,
        createdUtc: seedCreatedUtc,
        resolvedUtc: seedResolvedUtc,
        symbol: 'TESTEQ',
        decision: 'long',
        pWinCalibrated: 0.55,
        outcome: 0,
        realizedR: -1
      });
    }
    seedLedger.close();

    const haltedAnalyze = await client.callTool({
      name: 'analyze_asset',
      arguments: { symbol: 'TESTEQ', provider: 'offline', bars, persist: false }
    });
    const haltedObj = JSON.parse(readMcpText(haltedAnalyze)) as { verdict: string; laws: Array<{ id: string; status: string }> };
    assert.equal(haltedObj.verdict, 'NO-GO');
    assert.equal(haltedObj.laws.find((l) => l.id === 'cooloff_streak')?.status, 'FAIL');

    const scoreRes = await client.callTool({
      name: 'ledger_score',
      arguments: { resolveOpen: false }
    });
    const scoreObj = JSON.parse(readMcpText(scoreRes)) as { chainCheck: { valid: boolean }; summary: { totalVerdicts: number; todayRealizedLossR: number } };
    assert.equal(scoreObj.chainCheck.valid, true);
    assert.equal(scoreObj.summary.totalVerdicts, 2);
    assert.equal(scoreObj.summary.todayRealizedLossR, 2);

    // Invoke scan_watchlist tool directly over stdio MCP transport using locally-rejected invalid symbol (zero external network requests)
    const scanMcpRes = await client.callTool({
      name: 'scan_watchlist',
      arguments: { symbols: ['BAD/SYMBOL'], provider: 'offline', persist: false }
    });
    assert.equal(Boolean(scanMcpRes.isError), false);
    const scanMcpObj = JSON.parse(readMcpText(scanMcpRes)) as { scanned: number; errors: Array<{ symbol: string }> };
    assert.equal(scanMcpObj.scanned, 1);
    assert.equal(scanMcpObj.errors.length, 1);
  } finally {
    await client.close();
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('H1 persist=false reads existing risk state, M1 Pine v6 typed na, M3 MES feedPointValue, L1/L2/L3 safeguards', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sq-hml-'));
  const dbPath = join(dir, 'ledger.sqlite');
  const nowMs = Date.UTC(2026, 4, 14, 15, 0, 0);
  const bars = makeTrendingBars(360, { endMs: nowMs - 86_400_000 });
  const todayDate = new Date(nowMs).toISOString().slice(0, 10);

  try {
    // Seed daily loss >= 2R into real disk DB (H1)
    const ledger = new QuantLedger({ dbPath });
    for (let i = 0; i < 2; i += 1) {
      ledger.recordResolvedOutcomeForTest({
        id: `h1-loss-${i}`,
        createdUtc: `${todayDate}T08:00:00Z`,
        resolvedUtc: `${todayDate}T12:00:00Z`,
        symbol: 'AAPL',
        decision: 'long',
        pWinCalibrated: 0.55,
        outcome: 0,
        realizedR: -1
      });
    }
    ledger.close();

    // analyzeAsset with persist: false MUST STILL enforce daily loss limit from dbPath without mutating row count
    const readOnlyCheck = await analyzeAsset({
      symbol: 'AAPL',
      provider: 'offline',
      barsOverride: bars,
      nowUtcMs: nowMs,
      dbPath,
      persist: false
    });
    assert.equal(readOnlyCheck.verdict, 'NO-GO');
    assert.equal(readOnlyCheck.laws.find((l) => l.id === 'cooloff_streak')?.status, 'FAIL');

    const verifySameCount = new QuantLedger({ dbPath });
    assert.equal(verifySameCount.getCalibrationSummary(nowMs).totalVerdicts, 2);
    verifySameCount.close();

    // M1: NO-GO Pine Script v6 must declare `float` type on `na` lines to compile in TradingView
    assert.match(readOnlyCheck.pineScript, /float entryPrice = na/);
    assert.match(readOnlyCheck.pineScript, /float stopPrice\s+= na/);

    // M3: MES uses Yahoo ES=F volume (feedPointValue=50) while sizing contracts with pointValue=5
    const mesInd = computeIndicators('MES', 'FUTURES', 'override', bars, nowMs);
    const esInd = computeIndicators('ES', 'FUTURES', 'override', bars, nowMs);
    assert.equal(mesInd.pointValue, 5);
    assert.equal(mesInd.avgDollarVolume20, esInd.avgDollarVolume20);

    // L1: SLIMQUANT_ALLOW_ONLINE_LLM=0 blocks generateProposal directly across all callers
    const prevAllow = process.env.SLIMQUANT_ALLOW_ONLINE_LLM;
    process.env.SLIMQUANT_ALLOW_ONLINE_LLM = '0';
    try {
      await assert.rejects(
        () => generateProposal(readOnlyCheck.factpack, { provider: 'gemini', apiKey: 'AIzaSyDummyKey1234567890123456789012345' }),
        /SLIMQUANT_ALLOW_ONLINE_LLM=0/
      );
    } finally {
      if (prevAllow === undefined) delete process.env.SLIMQUANT_ALLOW_ONLINE_LLM;
      else process.env.SLIMQUANT_ALLOW_ONLINE_LLM = prevAllow;
    }

    // L2: Spaced/hyphenated non-advisory phrases & hollow "n/a" placeholders fail Laws #2 and #9-#11
    assert.throws(() => assertNonAdvisoryText('Guaranteed   risk   free  returns'), /Compliance guard/);
    const hollow = applyDeterministicLaws(readOnlyCheck.factpack, {
      ...readOnlyCheck.proposal,
      decision: 'long',
      entry: readOnlyCheck.factpack.indicators.lastClose,
      stop: readOnlyCheck.factpack.indicators.lastClose * 0.96,
      target: readOnlyCheck.factpack.indicators.lastClose * 1.1,
      thesis: 'n/a',
      edge: 'na',
      otherSide: 'none',
      invalidation: 'tbd'
    }, { ...DEFAULT_MANDATE, killSwitchPath: join(dir, 'KILL') }, nowMs);
    assert.equal(hollow.verdict, 'NO-GO');
    assert.equal(hollow.laws.find((l) => l.id === 'why_invalidation')?.status, 'FAIL');
    assert.equal(hollow.laws.find((l) => l.id === 'edge_concise')?.status, 'FAIL');
    assert.equal(hollow.laws.find((l) => l.id === 'adverse_selection')?.status, 'FAIL');

    // L3: doctor --db <nonexistent> must NOT create an empty sqlite file on disk
    const missingDb = join(dir, 'should-not-exist.sqlite');
    const out: string[] = [];
    const err: string[] = [];
    const exit = await runCli(['doctor', '--db', missingDb, '--json'], {
      stdout: (s) => out.push(s),
      stderr: (s) => err.push(s)
    });
    assert.equal(exit, 0);
    assert.equal(existsSync(missingDb), false);
    assert.equal((JSON.parse(out[0] ?? '{}') as { ledgerPresent: boolean }).ledgerPresent, false);
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 6, retryDelay: 50 });
  }
});

test('v6 P1/P2 audit fixes: short ledger resolution, tamper fields, SSRF NAT64/SIIT, word boundaries, CLI bounds & empty WF', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sq-v6-'));
  const outsideDir = mkdtempSync(join(tmpdir(), 'sq-outside-'));
  const dbPath = join(dir, 'ledger.sqlite');

  try {
    // 1. SSRF IPv6 SIIT ::ffff:0:0:0/96, local NAT64 64:ff9b:1::/48, and redirect block
    assert.equal(isPrivateOrReservedIp('0:0:0:0:ffff:0:1.2.3.4'), true);
    assert.equal(isPrivateOrReservedIp('64:ff9b:1::8.8.8.8'), true);
    await assert.rejects(
      () =>
        safeFetchHttps('https://data-api.binance.vision/api/v3/klines', {
          lookupFn: async () => [{ address: '13.35.10.20', family: 4 }],
          fetchImpl: async () => new Response(null, { status: 302 })
        }),
      /302|redirect/i
    );

    // 2. Redactor underscore env vars, empty-user redis URL, & non-matching plain prose ("Basic authentication")
    const extraRedacted = redactSecretsString(
      'DB_PASSWORD=topsecret99 MY_API_KEY=secret_value_12345 stripe=sk_live_1234567890abcdef1234 slack=xoxb-123456-789012-abcdef redis://:pass1234@host:6379 Authorization: Basic dXNlcjpwYXNzMTIz | Basic authentication method'
    );
    assert.doesNotMatch(extraRedacted, /topsecret99/);
    assert.doesNotMatch(extraRedacted, /secret_value_12345/);
    assert.doesNotMatch(extraRedacted, /sk_live_123456/);
    assert.doesNotMatch(extraRedacted, /xoxb-123456/);
    assert.doesNotMatch(extraRedacted, /pass1234/);
    assert.doesNotMatch(extraRedacted, /dXNlcjpwYXNzMTIz/);
    assert.match(extraRedacted, /Basic authentication method/);

    // 3. Canonical JSON hashing is key-order invariant & CJK EvidenceIndexer produces no cross-script ghost bigram
    assert.equal(canonicalJsonStringify({ b: 2, a: { d: 4, c: 3 } }), canonicalJsonStringify({ a: { c: 3, d: 4 }, b: 2 }));
    const cjkIdx = new EvidenceIndexer();
    cjkIdx.index([{ id: 'cjk', source: 'macro', title: '美聯儲 Fed 降息', text: '美聯儲 Fed 降息週期觀察' }]);
    assert.equal(cjkIdx.retrieveTop('儲降').length, 0);

    // 4. Symlink containment check via assertContainedDbPath (keep EPERM skip tightly around symlinkSync only)
    const linkSub = join(dir, 'escape-link');
    let linkCreated = false;
    try {
      symlinkSync(outsideDir, linkSub, process.platform === 'win32' ? 'junction' : 'dir');
      linkCreated = true;
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== 'EPERM') throw err;
    }
    if (linkCreated) {
      assert.throws(() => assertContainedDbPath('escape-link/evil.sqlite', dir), /Security error/);
    }

    // 5. Empty walk-forward bars no longer throw TypeError & 0-OOS external prior is capped below +2R break-even
    const emptyWf = runPurgedWalkForward([]);
    assert.equal(emptyWf.best.oosTrades, 0);
    assert.equal(emptyWf.best.oosStartDate, null);

    // Extreme volatility short proposal refuses negative 2R target cleanly
    const nowMs = Date.UTC(2026, 4, 14, 15, 0, 0);
    const bars = makeTrendingBars(360, { endMs: nowMs - 86_400_000 });
    const extremeShortFp = buildVerifiedFactPack({
      indicators: {
        ...computeIndicators('VOLATILE', 'EQUITY', 'override', bars, nowMs),
        lastClose: 10,
        atr14: 6
      },
      bestStrategy: { ...emptyWf.best, strategy: 'trend_sma_20_50', oosTrades: 10, oosProfitFactor: 1.5, oosSharpe: 1.2, activeSignalNow: 'short' },
      allStrategies: emptyWf.all,
      macro: evaluateMacroEnvironment(nowMs, 7),
      evidenceSnippets: [],
      historicalCalibration: {
        totalVerdicts: 0,
        resolvedCount: 0,
        expiredCount: 0,
        wins: 0,
        losses: 0,
        hitRate: null,
        meanPredictedPWin: null,
        brierScore: null,
        calibrationBias: 0,
        shrinkageFactor: 1,
        consecutiveLosses: 0,
        todayRealizedLossPct: 0,
        todayFallbackLossR: 0,
        todayRealizedLossR: 0,
        lastLossUtc: null,
        ledgerChainValid: true,
        ledgerEntries: 0,
        ledgerHeadSha256: '0'.repeat(64)
      }
    });
    assert.equal(buildOfflineProposal(extremeShortFp).decision, 'no trade');

    // Non-advisory word boundaries do not false-positive on "Small index" and reject punctuation/CJK bypasses
    assertNonAdvisoryText('Small index trend continuation above rising 50-day average.');
    assert.throws(() => assertNonAdvisoryText('risk/free profit strategy'), /Compliance guard/);
    assert.throws(() => assertNonAdvisoryText('保證穩賺不賠策略'), /Compliance guard/);
    assert.equal(checkKillSwitchActive(''), null);

    // 6. Short trade lifecycle in QuantLedger + fetch error safety + expanded SQLite tamper detection
    const ledger = new QuantLedger({ dbPath });
    const sample = await analyzeAsset({
      symbol: 'SPY',
      provider: 'offline',
      barsOverride: bars,
      nowUtcMs: nowMs,
      ledger,
      persist: false
    });
    ledger.recordVerdict({
      ...sample,
      id: 'sq-short-win',
      createdUtc: '2026-05-01T15:00:00Z',
      verdict: 'GO',
      decision: 'short',
      entry: 100,
      stop: 105,
      target1: 90,
      target2: 85,
      pWinRaw: 0.6,
      pWinCalibrated: 0.58
    });
    ledger.recordVerdict({
      ...sample,
      id: 'sq-short-open',
      createdUtc: '2026-03-01T15:00:00Z',
      verdict: 'GO',
      decision: 'short',
      entry: 100,
      stop: 105,
      target1: 90,
      target2: 85,
      pWinRaw: 0.6,
      pWinCalibrated: 0.58
    });

    // Transient network error must NOT falsely expire open >30d orders
    const errRes = await ledger.resolveOpenVerdicts(async () => {
      throw new Error('503 Upstream Timeout');
    }, '2026-05-15T15:00:00Z');
    assert.equal(errRes.expiredNow, 0);
    assert.equal(ledger.listVerdicts(10).find((r) => r.id === 'sq-short-open')?.status, 'OPEN');

    // Fill sq-short-win at 100 on Day 1, hit target1=90 (+2R) on Day 2
    const shortRes = await ledger.resolveOpenVerdicts(
      async (sym) =>
        sym === 'SPY'
          ? [
              { date: '2026-05-02', open: 99, high: 101, low: 98, close: 99, volume: 1_000_000 },
              { date: '2026-05-03', open: 98, high: 99, low: 89, close: 90, volume: 1_000_000 }
            ]
          : [],
      '2026-05-05T15:00:00Z'
    );
    const shortWinRow = ledger.listVerdicts(10).find((r) => r.id === 'sq-short-win');
    assert.equal(shortWinRow?.status, 'RESOLVED');
    assert.equal(shortWinRow?.outcome, 1);
    assert.equal(shortWinRow?.realizedR, 2);
    assert.ok(shortRes.resolvedNow >= 1);
    ledger.close();

    // Tampering verdicts.p_win_calibrated in SQLite MUST trigger verifyLedgerChain failure & fail-closed Law #7
    const raw = new DatabaseSync(dbPath);
    raw.prepare("UPDATE verdicts SET p_win_calibrated = 0.99 WHERE id = 'sq-short-win'").run();
    raw.close();
    const tamperedLedger = new QuantLedger({ dbPath });
    assert.equal(tamperedLedger.verifyLedgerChain().valid, false);
    const tamperedCal = tamperedLedger.getCalibrationSummary(nowMs);
    tamperedLedger.close();
    const tamperedLawCheck = applyDeterministicLaws(
      { ...sample.factpack, historicalCalibration: tamperedCal },
      {
        ...sample.proposal,
        decision: 'long',
        entry: sample.factpack.indicators.lastClose,
        stop: sample.factpack.indicators.lastClose * 0.96,
        target: sample.factpack.indicators.lastClose * 1.1
      },
      { ...DEFAULT_MANDATE, killSwitchPath: join(dir, 'KILL') },
      nowMs
    );
    assert.equal(tamperedLawCheck.verdict, 'NO-GO');
    assert.equal(tamperedLawCheck.laws.find((l) => l.id === 'cooloff_streak')?.status, 'FAIL');

    // 7. Yahoo fail-closed missing regular trading period + adjclose adjustment
    const todayStr = new Date(nowMs).toISOString().slice(0, 10);
    const yestStr = new Date(nowMs - 86_400_000).toISOString().slice(0, 10);
    const yNoMeta = await fetchDailyBars('SPY', {
      nowUtcMs: nowMs,
      lookupFn: async () => [{ address: '13.35.10.20', family: 4 }],
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            chart: {
              result: [
                {
                  timestamp: [Math.floor(Date.parse(`${yestStr}T14:30:00Z`) / 1000), Math.floor(Date.parse(`${todayStr}T14:30:00Z`) / 1000)],
                  indicators: {
                    quote: [{ open: [100, 102], high: [104, 105], low: [98, 101], close: [100, 103], volume: [1000, 1000] }],
                    adjclose: [{ adjclose: [95, 103] }]
                  }
                }
              ]
            }
          }),
          { status: 200 }
        )
    });
    assert.equal(yNoMeta.bars.length, 1);
    assert.equal(yNoMeta.bars[0]?.date, yestStr);
    assert.equal(yNoMeta.bars[0]?.close, 95);

    // 8. CLI strict bounds: --days 5 rejected, invalid JSON array file rejected
    const ioOut: string[] = [];
    const ioErr: string[] = [];
    const io = { stdout: (s: string) => ioOut.push(s), stderr: (s: string) => ioErr.push(s) };
    assert.equal(await runCli(['analyze', 'AAPL', '--days', '5'], io), 1);
    assert.match(ioErr[0] ?? '', /integer between 90 and 1000/);

    const arrFile = join(dir, 'array.json');
    writeFileSync(arrFile, '[1, 2, 3]', 'utf8');
    ioErr.length = 0;
    assert.equal(await runCli(['audit', 'AAPL', '--file', arrFile], io), 1);
    assert.match(ioErr[0] ?? '', /plain object/);

    // 9. External audit target=null fails min_rr; 0 OOS trades fails positive_ev; scanWatchlist honors persisted daily-loss breaker at 0 LLM tokens
    const nullTargetExt = await auditProposal({
      symbol: 'SPY',
      decision: 'long',
      entry: sample.factpack.indicators.lastClose,
      stop: sample.factpack.indicators.lastClose * 0.96,
      target: null,
      pWin: 0.7,
      thesis: 'Missing target external check.',
      edge: 'Should require explicit target instead of synthesizing 2R.',
      otherSide: 'Market maker passive inventory.',
      invalidation: 'Break below 4% stop level.',
      barsOverride: bars,
      nowUtcMs: nowMs,
      persist: false
    });
    assert.equal(nullTargetExt.verdict, 'NO-GO');
    assert.equal(nullTargetExt.laws.find((l) => l.id === 'min_rr')?.status, 'FAIL');

    const zeroOosExt = await auditProposal({
      symbol: 'FLATEXT',
      decision: 'long',
      entry: 100,
      stop: 96,
      target: 108,
      pWin: 0.48,
      thesis: 'Zero OOS prior test setup.',
      edge: 'Unvalidated setup must not pass on Beta prior.',
      otherSide: 'Noise liquidity balanced flow.',
      invalidation: 'Close below 96 stop.',
      barsOverride: makeFlatBars(260, nowMs - 86_400_000),
      nowUtcMs: nowMs,
      persist: false
    });
    assert.equal(zeroOosExt.verdict, 'NO-GO');
    assert.equal(zeroOosExt.laws.find((l) => l.id === 'positive_ev')?.status, 'FAIL');

    const scanDbPath = join(dir, 'scan-breaker.sqlite');
    const scanLedger = new QuantLedger({ dbPath: scanDbPath });
    const scanDate = new Date(nowMs).toISOString().slice(0, 10);
    for (let i = 0; i < 2; i += 1) {
      scanLedger.recordResolvedOutcomeForTest({
        id: `scan-loss-${i}`,
        createdUtc: `${scanDate}T08:00:00Z`,
        resolvedUtc: `${scanDate}T12:00:00Z`,
        symbol: 'SPY',
        decision: 'long',
        pWinCalibrated: 0.55,
        outcome: 0,
        realizedR: -1
      });
    }
    scanLedger.close();

    let scanLlmCalls = 0;
    const scanHalted = await scanWatchlist({
      symbols: ['SPY'],
      provider: 'gemini',
      apiKey: 'AIzaSyDummyKey1234567890123456789012345',
      barsMapOverride: { SPY: bars },
      nowUtcMs: nowMs,
      dbPath: scanDbPath,
      persist: false,
      fetchImpl: async () => {
        scanLlmCalls += 1;
        throw new Error('Must skip LLM when daily loss breaker already tripped');
      }
    });
    assert.equal(scanLlmCalls, 0);
    assert.equal(scanHalted.preGatedSkipped, 1);
    assert.equal(scanHalted.results[0]?.verdict, 'NO-GO');
    assert.equal(scanHalted.results[0]?.laws.find((l) => l.id === 'cooloff_streak')?.status, 'FAIL');

    // 10. Adaptive precision for sub-penny assets (0.000012), mixed EN/ZH & CJK sentence bounds, NaN mandate, & kill-file
    const microBars = makeTrendingBars(360, { endMs: nowMs - 86_400_000, startPrice: 0.000012, volScale: 500_000_000_000 });
    assert.ok(microBars[0]!.close < 0.001);
    const microLastClose = microBars[microBars.length - 1]!.close;
    const microAudit = await auditProposal({
      symbol: 'PEPEUSDT',
      decision: 'long',
      entry: roundPriceAdaptive(microLastClose),
      stop: roundPriceAdaptive(microLastClose * 0.94),
      target: roundPriceAdaptive(microLastClose * 1.12),
      pWin: 0.65,
      thesis: 'High liquidity breakout structure above 50-day mean.',
      edge: 'Positive volatility breakout with clear 2.0R payoff.',
      otherSide: 'Passive range supply absorbing spot bids.',
      invalidation: 'Daily close below trailing structural stop.',
      barsOverride: microBars,
      nowUtcMs: nowMs,
      persist: false
    });
    assert.ok(microAudit.factpack.indicators.lastClose > 0 && microAudit.factpack.indicators.lastClose < 0.001);
    assert.ok((microAudit.factpack.indicators.atr14 ?? 0) > 0);
    assert.ok((microAudit.entry ?? 0) > 0 && (microAudit.entry ?? 1) < 0.001);
    assert.doesNotMatch(microAudit.pineScript, /float entryPrice = 0\.00[^1-9]*\n/);
    assert.doesNotMatch(microAudit.markdownReport, /Planned Entry \| 0\.0000 /);

    // 11. v8 deep audit fixes: non-deadlocking calibration penalty (+0.20R strategy stays viable), CME post-close rollover bar preservation,
    // direct applyDeterministicLaws NaN guard, NFKC/risk-free-rate compliance, event_type SQL tamper detection, & scanWatchlist descending bars + persist guard
    assertNonAdvisoryText('Sharpe ratio measured above the risk-free rate.');
    assert.throws(() => assertNonAdvisoryText('Guaranteed ＢＵＹ ＮＯＷ signal'), /Compliance guard/);

    const directNanLaw = applyDeterministicLaws(
      sample.factpack,
      {
        ...sample.proposal,
        decision: 'long',
        entry: sample.factpack.indicators.lastClose,
        stop: sample.factpack.indicators.lastClose * 0.96,
        target: sample.factpack.indicators.lastClose * 1.1
      },
      { ...DEFAULT_MANDATE, kellyFraction: Number.NaN, killSwitchPath: join(dir, 'nonexistent-kill') },
      nowMs
    );
    assert.equal(directNanLaw.verdict, 'NO-GO');
    assert.equal(directNanLaw.laws.find((l) => l.id === 'cooloff_streak')?.status, 'FAIL');

    const viableCalDb = join(dir, 'cal-viable.sqlite');
    const viableLedger = new QuantLedger({ dbPath: viableCalDb });
    for (let i = 0; i < 10; i += 1) {
      const won = i < 4; // 40% actual vs 55% predicted -> +0.20R net positive expectancy at 2.0R!
      viableLedger.recordResolvedOutcomeForTest({
        id: `viable-${i}`,
        createdUtc: `2026-04-${String(10 + i).padStart(2, '0')}T10:00:00Z`,
        resolvedUtc: `2026-04-${String(11 + i).padStart(2, '0')}T10:00:00Z`,
        symbol: 'SPY',
        decision: 'long',
        pWinCalibrated: 0.55,
        outcome: won ? 1 : 0,
        realizedR: won ? 2 : -1
      });
    }
    const viableCal = viableLedger.getCalibrationSummary(nowMs);
    viableLedger.close();
    const viableCheck = applyDeterministicLaws(
      {
        ...sample.factpack,
        bestStrategy: {
          ...sample.factpack.bestStrategy,
          oosTrades: 15,
          oosProfitFactor: 1.8,
          oosSharpe: 1.4,
          oosRecentReturnPct: 8,
          overfitDecayRatio: 0.9,
          baselinePWin: 0.52,
          activeSignalNow: 'long'
        },
        historicalCalibration: viableCal
      },
      {
        ...sample.proposal,
        mode: 'external',
        decision: 'long',
        pWin: 0.52,
        entry: sample.factpack.indicators.lastClose,
        stop: sample.factpack.indicators.lastClose * 0.96,
        target: sample.factpack.indicators.lastClose * 1.08
      },
      { ...DEFAULT_MANDATE, killSwitchPath: join(dir, 'nonexistent-kill') },
      nowMs
    );
    assert.notEqual(
      viableCheck.verdict,
      'NO-GO',
      JSON.stringify({ ev: viableCheck.expectedValueR, pCal: viableCheck.pWinCalibrated, cal: viableCal, nonPass: viableCheck.laws.filter((l) => l.status !== 'PASS') })
    );
    assert.ok((viableCheck.expectedValueR ?? 0) > 0.1);

    // CME post-close 22:30 UTC rolled regPeriod (tomorrow's session) MUST keep today's closed futures bar
    const cmePostCloseNow = Date.UTC(2026, 4, 15, 22, 30, 0);
    const cmeBarTs = Math.floor(Date.UTC(2026, 4, 14, 23, 0, 0) / 1000);
    const cmeTodayClosedTs = Math.floor(Date.UTC(2026, 4, 15, 4, 0, 0) / 1000);
    const tomorrowRegStart = Math.floor(Date.UTC(2026, 4, 15, 23, 0, 0) / 1000);
    const tomorrowRegEnd = Math.floor(Date.UTC(2026, 4, 16, 22, 0, 0) / 1000);
    const esRolled = await fetchDailyBars('ES', {
      nowUtcMs: cmePostCloseNow,
      lookupFn: async () => [{ address: '13.35.10.20', family: 4 }],
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            chart: {
              result: [
                {
                  meta: { currentTradingPeriod: { regular: { start: tomorrowRegStart, end: tomorrowRegEnd } } },
                  timestamp: [cmeBarTs, cmeTodayClosedTs],
                  indicators: {
                    quote: [{ open: [5200, 5220], high: [5230, 5240], low: [5190, 5210], close: [5220, 5235], volume: [100000, 110000] }]
                  }
                }
              ]
            }
          }),
          { status: 200 }
        )
    });
    assert.equal(esRolled.bars.length, 2);

    // verifyLedgerChain catches direct mutation of ledger_chain.event_type
    const rawEvtDb = new DatabaseSync(viableCalDb);
    rawEvtDb.prepare("UPDATE ledger_chain SET event_type = 'HACK' WHERE seq = 1").run();
    rawEvtDb.close();
    const tamperedEvtLedger = new QuantLedger({ dbPath: viableCalDb });
    try {
      const evtCheck = tamperedEvtLedger.verifyLedgerChain();
      assert.equal(evtCheck.valid, false);
      assert.match(evtCheck.error ?? '', /metadata mismatch/i);
    } finally {
      tamperedEvtLedger.close();
    }

    // scanWatchlist rejects synthetic barsMapOverride + persist:true on default DB, and sorts descending bars properly
    await assert.rejects(
      () =>
        scanWatchlist({
          symbols: ['SPY'],
          barsMapOverride: { SPY: bars },
          persist: true
        }),
      /Cannot persist verdicts from synthetic barsMapOverride/
    );
    const descScan = await scanWatchlist({
      symbols: ['spy'],
      barsMapOverride: { SPY: [...bars].reverse() },
      nowUtcMs: nowMs,
      persist: false
    });
    assert.equal(descScan.results[0]?.laws.find((l) => l.id === 'data_freshness')?.status, 'PASS');

    assert.throws(() => assertNonAdvisoryText('這檔GUARANTEED翻倍，快ALL IN進場'), /Compliance guard/);
    assert.throws(() => assertNonAdvisoryText('保證穩、賺、不、賠'), /Compliance guard/);
    assert.throws(() => assertNonAdvisoryText('无风险收益保本高息'), /Compliance guard/);

    const verboseCjk = applyDeterministicLaws(
      sample.factpack,
      {
        ...sample.proposal,
        decision: 'long',
        entry: sample.factpack.indicators.lastClose,
        stop: sample.factpack.indicators.lastClose * 0.96,
        target: sample.factpack.indicators.lastClose * 1.1,
        thesis: '順勢突破五十日均線並且成交量顯著放大確認結構。',
        edge: '第一句。第二句！第三句？第四句。第五句。第六句，超過五句上限。',
        otherSide: '短線獲利回吐供給承壓於前高阻力帶。',
        invalidation: '日線收盤跌破止損結構位即失效。'
      },
      { ...DEFAULT_MANDATE, killSwitchPath: join(dir, 'nonexistent-kill') },
      nowMs
    );
    assert.equal(verboseCjk.verdict, 'NO-GO');
    assert.equal(verboseCjk.laws.find((l) => l.id === 'edge_concise')?.status, 'FAIL');

    await assert.rejects(
      () =>
        analyzeAsset({
          symbol: 'SPY',
          provider: 'offline',
          barsOverride: bars,
          nowUtcMs: nowMs,
          mandate: { capitalUsd: Number.NaN },
          persist: false
        }),
      /Invalid mandate\.capitalUsd/
    );

    const activeKillFile = join(dir, 'LIVE_KILL');
    writeFileSync(activeKillFile, 'halt\n', 'utf8');
    const prevKillEnv = process.env.SLIMQUANT_KILL_FILE;
    process.env.SLIMQUANT_KILL_FILE = activeKillFile;
    try {
      const killBlocked = await analyzeAsset({
        symbol: 'SPY',
        provider: 'offline',
        barsOverride: bars,
        nowUtcMs: nowMs,
        persist: false
      });
      assert.equal(killBlocked.verdict, 'NO-GO');
      assert.equal(killBlocked.laws.find((l) => l.id === 'kill_switch')?.status, 'FAIL');
    } finally {
      if (prevKillEnv === undefined) delete process.env.SLIMQUANT_KILL_FILE;
      else process.env.SLIMQUANT_KILL_FILE = prevKillEnv;
    }
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 6, retryDelay: 50 });
    rmSync(outsideDir, { recursive: true, force: true, maxRetries: 6, retryDelay: 50 });
  }
});

test('v9 security, concurrency, quant accuracy, and CLI/MCP regression suite', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sq-v9-'));
  try {
    // 1. ReDoS immunity & expanded secret redaction (quoted spaces, binance_secret, source/id)
    const t0 = performance.now();
    const evilUnderscore = `${'a_'.repeat(15_000)}!`;
    const evilDash = `${'a-'.repeat(15_000)}!`;
    const evilPem = `${'-----BEGIN PRIVATE KEY-----x'.repeat(3_000)}tail`;
    assert.equal(redactSecretsString(evilUnderscore), evilUnderscore);
    assert.equal(redactSecretsString(evilDash), evilDash);
    assert.equal(redactSecretsString(evilPem), '[REDACTED:PRIVATE_KEY_TRUNCATED]');
    const elapsedRedosMs = performance.now() - t0;
    assert.ok(elapsedRedosMs < 150, `Expected <150ms ReDoS guard, got ${elapsedRedosMs.toFixed(1)}ms`);

    const redacted = redactSecretsString(
      'password="my secret phrase 123" binance_secret=bnsec_9876543210abcdef refresh_token=\'tok value spaces 999\''
    );
    assert.ok(!redacted.includes('my secret phrase'));
    assert.ok(!redacted.includes('bnsec_9876543210abcdef'));
    assert.ok(!redacted.includes('tok value spaces 999'));

    const idx = new EvidenceIndexer();
    idx.index([
      {
        id: 'sk-ant-api03-1234567890abcdefghij',
        source: 'https://bot:supersecretpass@exchange.example.com/feed',
        title: 'ＳＰＹ ストップ トレード分析',
        publishedAt: '2026-05-14',
        text: `${'🚀'.repeat(190)} トレード戦略検証`
      }
    ]);
    const snips = idx.retrieveTop('spy ストップ トレード', 2, 120);
    assert.equal(snips.length, 1);
    assert.ok(!snips[0]!.id.includes('1234567890abcdefghij'));
    assert.ok(!snips[0]!.source.includes('supersecretpass'));
    // Surrogate-safe slicing never emits unpaired trailing high surrogate
    assert.equal(/[\uD800-\uDBFF]$/.test(snips[0]!.excerpt.replace(/\.\.\.$/, '')), false);

    // 2. Symbol validation, BTC-USDT normalization, flat RSI=50, Yahoo pre-market bar exclusion & adjFactor carry
    assert.throws(() => inferAssetClass('../../etc/passwd'), /Invalid market symbol/);
    assert.equal(inferAssetClass('BTC-USDT').fetchSymbol, 'BTCUSDT');

    const flatBars: OhlcvBar[] = Array.from({ length: 120 }, (_, i) => ({
      date: new Date(Date.UTC(2026, 0, 1 + i)).toISOString().slice(0, 10),
      open: 100,
      high: 101,
      low: 99,
      close: 100,
      volume: 1_000_000
    }));
    assert.equal(computeIndicators('FLAT', 'EQUITY', 'override', flatBars).rsi14, 50);

    const preMarketNow = Date.UTC(2026, 4, 12, 10, 0, 0);
    const prevDayTs = Math.floor(Date.UTC(2026, 4, 10, 13, 30, 0) / 1000);
    const ydayTs = Math.floor(Date.UTC(2026, 4, 11, 13, 30, 0) / 1000);
    const todayPlaceholderTs = Math.floor(Date.UTC(2026, 4, 12, 0, 0, 0) / 1000);
    const todayRegStart = Math.floor(Date.UTC(2026, 4, 12, 13, 30, 0) / 1000);
    const todayRegEnd = Math.floor(Date.UTC(2026, 4, 12, 20, 0, 0) / 1000);
    const yahooPreMarket = await fetchDailyBars('SPY', {
      nowUtcMs: preMarketNow,
      lookupFn: async () => [{ address: '13.35.10.20', family: 4 }],
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            chart: {
              result: [
                {
                  meta: { currentTradingPeriod: { regular: { start: todayRegStart, end: todayRegEnd } } },
                  timestamp: [prevDayTs, ydayTs, todayPlaceholderTs],
                  indicators: {
                    quote: [
                      {
                        open: [200, 202, 205],
                        high: [204, 206, 209],
                        low: [198, 200, 201],
                        close: [202, 204, 208],
                        volume: [1_000_000, 1_100_000, 0]
                      }
                    ],
                    adjclose: [{ adjclose: [101, null, 208] }]
                  }
                }
              ]
            }
          }),
          { status: 200 }
        )
    });
    assert.equal(yahooPreMarket.bars.length, 2);
    assert.equal(yahooPreMarket.bars[1]!.date, '2026-05-11');
    // Missing adjclose on 2026-05-11 carries forward prior valid 0.5 adjustment factor rather than jumping to 1.0
    assert.equal(yahooPreMarket.bars[1]!.close, 102);

    // 3. Walk-forward holdBars=0 guard & minEmbargo>=50 even when lookbackBars=10
    const trendBars = makeTrendingBars(320, { endMs: Date.UTC(2026, 4, 12) });
    assert.throws(() => runPurgedWalkForward(trendBars, { holdBars: 0 }), /holdBars/);
    const lowLookbackWf = runPurgedWalkForward(trendBars, { lookbackBars: 10, holdBars: 10, embargoBars: 40 });
    assert.equal(lowLookbackWf.best.embargoSatisfied, false);

    // 4. Laws: $10 BTC small capital NO-GO instead of GO SMALLER qty=0, NaN bypass block, negative short target, compliance idioms, CJK concise threshold
    const btcNow = Date.UTC(2026, 4, 12, 15, 0, 0);
    const btcBars = makeTrendingBars(360, { endMs: btcNow - 86_400_000, startPrice: 60_000 });
    const btcSample = await analyzeAsset({
      symbol: 'BTCUSDT',
      provider: 'offline',
      barsOverride: btcBars,
      nowUtcMs: btcNow,
      persist: false
    });
    const tinyBtc = applyDeterministicLaws(
      btcSample.factpack,
      {
        ...btcSample.proposal,
        decision: 'long',
        entry: btcSample.factpack.indicators.lastClose,
        stop: btcSample.factpack.indicators.lastClose * 0.96,
        target: btcSample.factpack.indicators.lastClose * 1.1,
        pWin: 0.72,
        thesis: 'Trend continuation on breakout above resistance.',
        edge: 'Breakout structure shows positive follow-through above ATR band.',
        otherSide: 'Profit taking supply rests near recent swing highs.',
        invalidation: 'Daily close back inside prior range invalidates thesis.'
      },
      { ...DEFAULT_MANDATE, capitalUsd: 10, killSwitchPath: join(dir, 'none') },
      btcNow
    );
    assert.equal(tinyBtc.verdict, 'NO-GO');
    assert.equal(tinyBtc.sizing, null);
    assert.equal(tinyBtc.laws.find((l) => l.id === 'gap_tail')?.status, 'FAIL');

    const nanWfBypass = applyDeterministicLaws(
      {
        ...btcSample.factpack,
        bestStrategy: { ...btcSample.factpack.bestStrategy, oosSharpe: Number.NaN }
      },
      btcSample.proposal,
      { ...DEFAULT_MANDATE, killSwitchPath: join(dir, 'none') },
      btcNow
    );
    assert.equal(nanWfBypass.verdict, 'NO-GO');
    assert.equal(nanWfBypass.laws.find((l) => l.id === 'overfit_decay')?.status, 'FAIL');

    const staleCrypto = applyDeterministicLaws(
      {
        ...btcSample.factpack,
        indicators: { ...btcSample.factpack.indicators, latestBarAgeDays: 2.5 }
      },
      btcSample.proposal,
      { ...DEFAULT_MANDATE, maxDataAgeDays: 5.0, killSwitchPath: join(dir, 'none') },
      btcNow
    );
    assert.equal(staleCrypto.laws.find((l) => l.id === 'data_freshness')?.status, 'FAIL');

    // External long target > 3R leaves target2=null instead of inverted target2 < target1
    const extTargetCheck = applyDeterministicLaws(
      btcSample.factpack,
      {
        ...btcSample.proposal,
        mode: 'external',
        decision: 'long',
        entry: btcSample.factpack.indicators.lastClose,
        stop: btcSample.factpack.indicators.lastClose * 0.96,
        target: btcSample.factpack.indicators.lastClose * 1.25,
        pWin: 0.65,
        thesis: 'Momentum breakout with strong liquidity participation.',
        edge: 'U.S. demand vs. supply, e.g. spot flows above 50-day mean, not guaranteed.',
        otherSide: 'All-in cost and slippage risk rise near round levels.',
        invalidation: 'Daily close below 50-day average invalidates.'
      },
      { ...DEFAULT_MANDATE, killSwitchPath: join(dir, 'none') },
      btcNow
    );
    assert.equal(extTargetCheck.laws.find((l) => l.id === 'non_advisory')?.status, 'PASS');
    assert.equal(extTargetCheck.laws.find((l) => l.id === 'edge_concise')?.status, 'PASS');
    assert.equal(extTargetCheck.target2, null);

    // Zero-width obfuscation still rejected while cross-field "all" + "in ..." passes and concise CJK passes
    assert.throws(() => assertNonAdvisoryText('B\u200bU\u200bY N\u200bO\u200bW'), /Compliance guard/);
    const crossFieldSafe = applyDeterministicLaws(
      btcSample.factpack,
      {
        ...btcSample.proposal,
        decision: 'long',
        entry: btcSample.factpack.indicators.lastClose,
        stop: btcSample.factpack.indicators.lastClose * 0.96,
        target: btcSample.factpack.indicators.lastClose * 1.1,
        pWin: 0.72,
        thesis: '均線突破並且站穩結構支撐位 all',
        edge: 'in this trend, risk-free rates support carry.',
        otherSide: '短線賣壓出籠',
        invalidation: '跌破212止損'
      },
      { ...DEFAULT_MANDATE, killSwitchPath: join(dir, 'none') },
      btcNow
    );
    assert.equal(crossFieldSafe.laws.find((l) => l.id === 'non_advisory')?.status, 'PASS');
    assert.equal(crossFieldSafe.laws.find((l) => l.id === 'why_invalidation')?.status, 'PASS');

    // Wide short auto target negative guard
    const wideShort = applyDeterministicLaws(
      btcSample.factpack,
      {
        ...btcSample.proposal,
        mode: 'offline',
        decision: 'short',
        entry: btcSample.factpack.indicators.lastClose,
        stop: btcSample.factpack.indicators.lastClose * 1.6,
        target: null
      },
      { ...DEFAULT_MANDATE, killSwitchPath: join(dir, 'none') },
      btcNow
    );
    assert.equal(wideShort.verdict, 'NO-GO');
    assert.equal(wideShort.target1, null);
    assert.equal(wideShort.target2, null);

    // 5. Ledger v9: rolling 24h breaker across UTC midnight, concurrent resolution guard, target2 SQLite tamper, readOnly DB
    const dbPath = join(dir, 'v9-ledger.sqlite');
    const l1 = new QuantLedger({ dbPath });
    const l2 = new QuantLedger({ dbPath });
    try {
      l1.recordResolvedOutcomeForTest({
        id: 'sq-midnight-loss',
        createdUtc: '2026-05-09T15:00:00Z',
        resolvedUtc: '2026-05-10T21:00:00Z',
        symbol: 'SPY',
        decision: 'long',
        pWinCalibrated: 0.6,
        outcome: 0,
        realizedR: -1
      });
      // At 2026-05-11T04:00:00Z (7 hours later across UTC midnight), rolling 24h loss MUST still count!
      const rollingCal = l1.getCalibrationSummary(Date.UTC(2026, 4, 11, 4, 0, 0));
      assert.equal(rollingCal.todayRealizedLossR, 1);

      l1.recordVerdict({
        ...btcSample,
        id: 'sq-race-verdict',
        createdUtc: '2026-05-05T15:00:00Z',
        symbol: 'SPY',
        verdict: 'GO',
        decision: 'long',
        entry: 100,
        stop: 95,
        target1: 110,
        target2: 115
      });
      const fillBars: OhlcvBar[] = [
        { date: '2026-05-06', open: 100, high: 102, low: 99, close: 101, volume: 1_000_000 },
        { date: '2026-05-07', open: 101, high: 112, low: 100, close: 111, volume: 1_000_000 }
      ];
      const [rA, rB] = await Promise.all([
        l1.resolveOpenVerdicts(async () => fillBars, '2026-05-10T15:00:00Z'),
        l2.resolveOpenVerdicts(async () => fillBars, '2026-05-10T15:00:00Z')
      ]);
      assert.equal(rA.resolvedNow + rB.resolvedNow, 1);
      assert.equal(l1.verifyLedgerChain().valid, true);
    } finally {
      l1.close();
      l2.close();
    }

    const roLedger = new QuantLedger({ dbPath, readOnly: true });
    try {
      assert.equal(roLedger.verifyLedgerChain().valid, true);
      assert.throws(() => roLedger.repairJsonlFromSqlite(), /read-only/i);
    } finally {
      roLedger.close();
    }

    // Tampering secondary column target2 in SQLite MUST now fail verifyLedgerChain()
    const tamperTargetDb = new DatabaseSync(dbPath);
    tamperTargetDb.prepare("UPDATE verdicts SET target2 = 999 WHERE id = 'sq-race-verdict'").run();
    tamperTargetDb.close();
    const checkTamperTarget = new QuantLedger({ dbPath, readOnly: true });
    try {
      assert.equal(checkTamperTarget.verifyLedgerChain().valid, false);
    } finally {
      checkTamperTarget.close();
    }

    // 6. SSRF & Anthropic prompt/token hardening & CLI v9 fixes
    assert.equal(isPrivateOrReservedIp('2001:2::1'), true);
    assert.equal(isPrivateOrReservedIp('2001:10::1'), true);
    await assert.rejects(() => assertSafePublicHttpsUrl('https://sub.localhost/test'), /Blocked restricted host/);

    const prevLlmAllow = process.env.SLIMQUANT_ALLOW_ONLINE_LLM;
    process.env.SLIMQUANT_ALLOW_ONLINE_LLM = 'FALSE';
    try {
      await assert.rejects(
        () =>
          generateProposal(btcSample.factpack, {
            provider: 'anthropic',
            apiKey: 'sk-ant-test-key-0123456789abcdef',
            fetchImpl: async () => new Response('{}', { status: 200 })
          }),
        /disabled by SLIMQUANT_ALLOW_ONLINE_LLM/
      );
    } finally {
      if (prevLlmAllow === undefined) delete process.env.SLIMQUANT_ALLOW_ONLINE_LLM;
      else process.env.SLIMQUANT_ALLOW_ONLINE_LLM = prevLlmAllow;
    }

    let seenMaxTokens = 0;
    await assert.rejects(
      () =>
        generateProposal(btcSample.factpack, {
          provider: 'anthropic',
          apiKey: 'sk-ant-test-key-0123456789abcdef',
          fetchImpl: async (_url, init) => {
            const parsed = JSON.parse(String(init?.body ?? '{}')) as { max_tokens?: number };
            seenMaxTokens = parsed.max_tokens ?? 0;
            return new Response(
              JSON.stringify({
                stop_reason: 'max_tokens',
                content: [{ type: 'text', text: '{"decision":"long"' }],
                usage: { input_tokens: 100, output_tokens: 1024 }
              }),
              { status: 200 }
            );
          }
        }),
      /truncated at max_tokens/
    );
    assert.equal(seenMaxTokens, 1024);

    const errOut: string[] = [];
    const stdOut: string[] = [];
    const cliIo = { stdout: (s: string) => stdOut.push(s), stderr: (s: string) => errOut.push(s) };

    const missingScoreDb = join(dir, 'never-created-score.sqlite');
    const scoreTxtOut = join(dir, 'score.txt');
    assert.equal(await runCli(['score', '--db', missingScoreDb, '--out', scoreTxtOut], cliIo), 0);
    assert.equal(existsSync(missingScoreDb), false);
    assert.equal(existsSync(scoreTxtOut), true);

    assert.equal(await runCli(['analyze', 'SPY', '--out', '   '], cliIo), 1);
    assert.equal(await runCli(['analyze', 'SPY', '--out', '--bogus'], cliIo), 1);

    const corruptDb = join(dir, 'corrupt.sqlite');
    writeFileSync(corruptDb, 'not a sqlite database', 'utf8');
    stdOut.length = 0;
    assert.equal(await runCli(['doctor', '--db', corruptDb, '--json'], cliIo), 1);
    const corruptReport = JSON.parse(stdOut[0] ?? '{}') as { ok: boolean; sqliteOk: boolean };
    assert.equal(corruptReport.ok, false);
    assert.equal(corruptReport.sqliteOk, false);
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 6, retryDelay: 50 });
  }
});

test('v10 fail-closed truncated PEM/PGP redaction, clause/CJK firewall, stale-lock recovery, asset-close, & strict CLI allowlist', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sq-v10-'));
  try {
    // 1. Truncated PEM fail-closed + PGP private key block + Auth/Cookie/single-token URL/concat env vars
    const truncPem = '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEASecretMaterialNeverLeak';
    const redTrunc = redactSecretsString(truncPem);
    assert.equal(redTrunc, '[REDACTED:PRIVATE_KEY_TRUNCATED]');
    assert.ok(!redTrunc.includes('SecretMaterialNeverLeak'));

    const pgpAndHeaders = redactSecretsString(
      [
        '-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBGSecretKeyBody\n-----END PGP PRIVATE KEY BLOCK-----',
        'Authorization: Token tok_abc1234567890xyz',
        'Cookie: theme=dark; session_id=sess_secret_987654321',
        'https://ghp_1234567890abcdef9999@github.com/org/repo.git',
        'DBPASSWORD=super_secret_pw_99 JWTSECRET=jwt_signing_secret_xyz'
      ].join('\n')
    );
    assert.ok(!pgpAndHeaders.includes('lQOYBGSecretKeyBody'));
    assert.ok(!pgpAndHeaders.includes('tok_abc1234567890xyz'));
    assert.ok(!pgpAndHeaders.includes('sess_secret_987654321'));
    assert.ok(!pgpAndHeaders.includes('ghp_1234567890abcdef9999'));
    assert.ok(!pgpAndHeaders.includes('super_secret_pw_99'));
    assert.ok(!pgpAndHeaders.includes('jwt_signing_secret_xyz'));

    // 2. Clause boundary smuggling blocked + extended invisible chars stripped + CJK negation disclaimers exempted
    assert.throws(() => assertNonAdvisoryText('This trade is risk-free. Rates are rising.'), /Compliance guard/);
    assert.throws(() => assertNonAdvisoryText('Risk? No. Guaranteed profit.'), /Compliance guard/);
    assert.throws(() => assertNonAdvisoryText('Risk? No, guaranteed profit.'), /Compliance guard/);
    assert.throws(() => assertNonAdvisoryText('Go all in. Costs are low.'), /Compliance guard/);
    assert.throws(() => assertNonAdvisoryText('G\u034FUARANTEED\u061C\uFE0F upside'), /Compliance guard/);

    // Legitimate Chinese compliance disclaimers pass while positive promo remains blocked
    assertNonAdvisoryText('本策略不保證獲利，投資並非穩賺不賠，請控制風險。');
    assertNonAdvisoryText('歷史回測無法保證獲利，絕非無風險收益。');
    assert.throws(() => assertNonAdvisoryText('本檔保證獲利必賺'), /Compliance guard/);

    // 3. SLIMQUANT_DATA_DIR/KILL activation & path masking + finite pointValue > 0 in Law #3
    const isolatedKillDir = join(dir, 'data-kill-dir');
    const prevDataDir = process.env.SLIMQUANT_DATA_DIR;
    process.env.SLIMQUANT_DATA_DIR = isolatedKillDir;
    const trendBars = makeTrendingBars(360, { endMs: Date.UTC(2026, 4, 14) });
    const nowMs = Date.UTC(2026, 4, 15, 15, 0, 0);
    try {
      const sample = await analyzeAsset({
        symbol: 'SPY',
        provider: 'offline',
        barsOverride: trendBars,
        nowUtcMs: nowMs,
        persist: false
      });
      mkdirSync(isolatedKillDir, { recursive: true });
      const killFile = join(isolatedKillDir, 'KILL');
      writeFileSync(killFile, 'halt\n', 'utf8');
      assert.equal(checkKillSwitchActive('KILL'), killFile);
      const haltedByDataDir = applyDeterministicLaws(sample.factpack, sample.proposal, DEFAULT_MANDATE, nowMs);
      const killLaw = haltedByDataDir.laws.find((l) => l.id === 'kill_switch');
      assert.equal(killLaw?.status, 'FAIL');
      assert.ok(!killLaw!.reason.includes(isolatedKillDir), 'Law #1 must not expose host filesystem directory');

      const badPointValue = applyDeterministicLaws(
        {
          ...sample.factpack,
          indicators: { ...sample.factpack.indicators, pointValue: 0 }
        },
        sample.proposal,
        { ...DEFAULT_MANDATE, killSwitchPath: join(dir, 'none') },
        nowMs
      );
      assert.equal(badPointValue.verdict, 'NO-GO');
      assert.equal(badPointValue.laws.find((l) => l.id === 'data_freshness')?.status, 'FAIL');
    } finally {
      if (prevDataDir === undefined) delete process.env.SLIMQUANT_DATA_DIR;
      else process.env.SLIMQUANT_DATA_DIR = prevDataDir;
    }

    // 4. Ledger stale lock reclaim + OPEN resolved_reason tamper detection + Asset close timestamps (EDT vs CRYPTO)
    const staleDb = join(dir, 'stale-reclaim.sqlite');
    const staleLock = `${staleDb}.lock`;
    writeFileSync(staleLock, '99999999:dead-token\n', 'utf8');
    const staleTime = new Date(Date.now() - 40_000);
    utimesSync(staleLock, staleTime, staleTime);
    const ledger = new QuantLedger({ dbPath: staleDb });
    try {
      const check = ledger.verifyLedgerChain();
      assert.equal(check.valid, true);
      assert.equal(existsSync(`${staleLock}.reclaim`), false);

      const sampleV = await analyzeAsset({
        symbol: 'SPY',
        provider: 'offline',
        barsOverride: trendBars,
        nowUtcMs: nowMs,
        persist: false
      });
      ledger.recordVerdict({
        ...sampleV,
        id: 'sq-open-reason-check',
        createdUtc: '2026-05-10T15:00:00Z',
        symbol: 'SPY',
        verdict: 'GO',
        decision: 'long',
        entry: 100,
        stop: 95,
        target1: 110,
        target2: 115
      });

      // CRYPTO verdict bar 2026-05-11 must NOT resolve before 23:59:59Z, whereas EDT US Equity resolves at 20:00:00Z
      ledger.recordVerdict({
        ...sampleV,
        id: 'sq-crypto-close-check',
        createdUtc: '2026-05-10T15:00:00Z',
        symbol: 'BTCUSDT',
        verdict: 'GO',
        decision: 'long',
        entry: 100,
        stop: 95,
        target1: 110,
        target2: 115
      });
      const beforeCryptoClose = await ledger.resolveOpenVerdicts(
        async () => [{ date: '2026-05-11', open: 100, high: 102, low: 94, close: 96, volume: 1_000_000 }],
        '2026-05-11T21:30:00Z'
      );
      assert.equal(beforeCryptoClose.resolvedNow, 1); // SPY resolved (EDT close 20:00Z <= 21:30Z), BTCUSDT waited
      assert.equal(ledger.listVerdicts(10).find((r) => r.id === 'sq-crypto-close-check')?.status, 'OPEN');
    } finally {
      ledger.close();
    }

    // Tampering resolved_reason on OPEN/SKIPPED row must trigger verifyLedgerChain() failure
    const tamperReasonDb = new DatabaseSync(staleDb);
    tamperReasonDb.prepare("UPDATE verdicts SET resolved_reason = 'spoofed' WHERE id = 'sq-crypto-close-check'").run();
    tamperReasonDb.close();
    const roCheck = new QuantLedger({ dbPath: staleDb, readOnly: true });
    try {
      assert.equal(roCheck.verifyLedgerChain().valid, false);
      assert.throws(() => roCheck.repairJsonlFromSqlite(), /read-only/i);
    } finally {
      roCheck.close();
    }

    // 5. SSRF header sanitization & IPv6 v2/doc CIDRs + WalkForward/MarketData/LLM/Audit/CLI checks
    assert.equal(isPrivateOrReservedIp('2001:20::1'), true);
    assert.equal(isPrivateOrReservedIp('3fff::1'), true);
    await assert.rejects(() => safeFetchHttps('https://example.com', { maxBytes: 0 }), /Invalid maxBytes/);

    let sentHeaders: Record<string, string> = {};
    const okFetch = await safeFetchHttps('https://api.example.com/data', {
      headers: { Host: 'evil.attacker', 'Accept-Encoding': 'gzip', 'X-Custom': 'ok' },
      lookupFn: async () => [{ address: '13.35.10.20', family: 4 }],
      fetchImpl: async (_u, init) => {
        sentHeaders = (init?.headers ?? {}) as Record<string, string>;
        return new Response('{"ok":true}', { status: 200 });
      }
    });
    assert.equal(okFetch.ok, true);
    assert.equal('Host' in sentHeaders, false);
    assert.equal(sentHeaders['accept-encoding'], 'identity');
    assert.equal(sentHeaders['X-Custom'], 'ok');

    assert.equal(inferAssetClass('ES=F').assetClass, 'FUTURES');
    assert.equal(inferAssetClass('ES=F').pointValue, 50);
    assert.throws(() => runPurgedWalkForward(trendBars, { trainRatio: 1.5 }), /trainRatio/);
    assert.throws(() => runPurgedWalkForward(trendBars, { feeBps: -2 }), /feeBps/);

    await assert.rejects(
      () =>
        auditProposal({
          symbol: 'SPY',
          barsOverride: trendBars,
          nowUtcMs: nowMs,
          decision: 'long',
          entry: 100,
          stop: 95,
          target: 110,
          pWin: 55,
          thesis: 'Test thesis.',
          edge: 'Test edge.',
          otherSide: 'Counterparty',
          invalidation: 'Stop break',
          persist: false
        }),
      /Invalid pWin/
    );

    const sampleFactpack = (
      await analyzeAsset({ symbol: 'SPY', provider: 'offline', barsOverride: trendBars, nowUtcMs: nowMs, persist: false })
    ).factpack;
    await assert.rejects(
      () =>
        generateProposal(sampleFactpack, {
          provider: 'openai',
          apiKey: 'sk-test-openai-key-1234567890abcdef',
          fetchImpl: async () =>
            new Response(
              JSON.stringify({
                choices: [{ finish_reason: 'length', message: { content: '{"decision":"long"' } }],
                usage: { prompt_tokens: 100, completion_tokens: 1024 }
              }),
              { status: 200 }
            )
        }),
      /ended unexpectedly/
    );
    await assert.rejects(
      () =>
        generateProposal(sampleFactpack, {
          provider: 'gemini',
          apiKey: 'AIzaSyDummyKey1234567890123456789012345',
          fetchImpl: async () =>
            new Response(
              JSON.stringify({
                candidates: [{ finishReason: 'MAX_TOKENS', content: { parts: [{ text: '{"decision":"long"' }] } }],
                usageMetadata: { promptTokenCount: 100, candidatesTokenCount: 1024 }
              }),
              { status: 200 }
            )
        }),
      /ended unexpectedly/
    );

    // buildOfflineProposal respects configured minOosTrades
    const flexOffline = buildOfflineProposal(
      { ...sampleFactpack, bestStrategy: { ...sampleFactpack.bestStrategy, oosTrades: 3, activeSignalNow: 'long', oosProfitFactor: 1.5 } },
      2
    );
    assert.equal(flexOffline.decision, 'long');

    const cliOut: string[] = [];
    const cliErr: string[] = [];
    const cliIo = { stdout: (s: string) => cliOut.push(s), stderr: (s: string) => cliErr.push(s) };
    assert.equal(await runCli(['analyze', 'AAPL', 'MSFT'], cliIo), 1);
    assert.equal(await runCli(['pine', 'AAPL', '--json'], cliIo), 1);
    assert.equal(await runCli(['doctor', '--db', ':memory:', '--json'], cliIo), 0);
    assert.equal(existsSync(resolve(':memory:')), false);

    // 6. V11 polish checks: url_single_token ($2 preservation), cooperative resolveOpenVerdicts deadlineMs, dead-PID reclaim <30s, Anthropic refusal, FX 5-digit price display
    const unprefixedUrl = 'https://myCustomSecretToken98765@git.example.com/org/repo.git';
    const maskedUrl = redactSecretsString(unprefixedUrl);
    assert.equal(maskedUrl, 'https://[REDACTED:TOKEN]@git.example.com/org/repo.git');
    assert.ok(!maskedUrl.includes('$3'));

    assert.equal(formatDisplayPrice(1.08425), '1.08425');

    await assert.rejects(
      () =>
        generateProposal(sampleFactpack, {
          provider: 'anthropic',
          apiKey: 'sk-ant-test-key-0123456789abcdef',
          fetchImpl: async () =>
            new Response(
              JSON.stringify({
                stop_reason: 'refusal',
                content: [{ type: 'text', text: '' }],
                usage: { input_tokens: 100, output_tokens: 10 }
              }),
              { status: 200 }
            )
        }),
      /ended unexpectedly \(refusal/
    );

    const deadPidDb = join(dir, 'dead-pid-early.sqlite');
    const deadPidLock = `${deadPidDb}.lock`;
    writeFileSync(deadPidLock, '99999999:crashed-worker\n', 'utf8');
    const recentDead = new Date(Date.now() - 600);
    utimesSync(deadPidLock, recentDead, recentDead);
    const deadRecoveredLedger = new QuantLedger({ dbPath: deadPidDb });
    try {
      const sampleRes = await analyzeAsset({ symbol: 'SPY', provider: 'offline', barsOverride: trendBars, nowUtcMs: nowMs, persist: false });
      deadRecoveredLedger.recordVerdict({
        ...sampleRes,
        id: 'sq-deadline-coop',
        createdUtc: '2026-05-10T15:00:00Z',
        symbol: 'SPY',
        verdict: 'GO',
        decision: 'long',
        entry: 100,
        stop: 95,
        target1: 110,
        target2: 115
      });
      let fetchedCount = 0;
      const coopOut = await deadRecoveredLedger.resolveOpenVerdicts(
        async () => {
          fetchedCount += 1;
          return [{ date: '2026-05-11', open: 100, high: 112, low: 99, close: 111, volume: 1_000_000 }];
        },
        '2026-05-12T15:00:00Z',
        { deadlineMs: Date.now() - 1 }
      );
      assert.equal(fetchedCount, 0);
      assert.equal(coopOut.resolvedNow, 0);
      assert.equal(deadRecoveredLedger.verifyLedgerChain().valid, true);
    } finally {
      deadRecoveredLedger.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 6, retryDelay: 50 });
  }
});

test('v12 PEM fail-open fix, WF short-series purge, Gemini/OpenAI contracts, Unicode firewall, zero-ADV gate, & ledger safety', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sq-v12-'));
  try {
    // 1. PEM unclosed non-private header must never eat subsequent PRIVATE KEY header, plus quoted JSON Cookie & ws/ssh URL masking
    const chainedPem =
      '-----BEGIN CERTIFICATE\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEASecretKeyBody\n-----END RSA PRIVATE KEY-----';
    const maskedPem = redactSecretsString(chainedPem);
    assert.ok(!maskedPem.includes('MIIEowIBAAKCAQEASecretKeyBody'));
    assert.ok(maskedPem.includes('[REDACTED:PRIVATE_KEY]'));

    const chainedFooterPem =
      '-----BEGIN PRIVATE KEY-----\nTOPSECRETKEYDATA\n-----END CERTIFICATE\n-----END PRIVATE KEY-----';
    const maskedFooter = redactSecretsString(chainedFooterPem);
    assert.ok(!maskedFooter.includes('TOPSECRETKEYDATA'));
    assert.ok(maskedFooter.includes('[REDACTED:PRIVATE_KEY]'));

    const jsonCookie = '{"Cookie": "session=supersecret123456; sid=othersecret987654"}';
    const maskedCookie = redactSecretsString(jsonCookie);
    assert.ok(!maskedCookie.includes('supersecret123456'));
    assert.ok(!maskedCookie.includes('othersecret987654'));

    const escapedSecret = redactSecretsString('{"api_key":"secret\\"value123456","ws":"wss://alice:passsecret123@feed.example.com"}');
    assert.ok(!escapedSecret.includes('value123456'));
    assert.ok(!escapedSecret.includes('passsecret123'));

    // 2. Trailing dot IPv4 loopback check & Crypto 365-day high52w window
    assert.equal(isPrivateOrReservedIp('127.0.0.1.'), true);
    const cryptoYearBars: OhlcvBar[] = Array.from({ length: 365 }, (_, i) => {
      const dt = new Date(Date.UTC(2025, 0, 1 + i)).toISOString().slice(0, 10);
      const isSpike = i === 0;
      return {
        date: dt,
        open: isSpike ? 250 : 100,
        high: isSpike ? 260 : 105,
        low: 95,
        close: 100,
        volume: 10_000
      };
    });
    const cryptoInd = computeIndicators('BTCUSDT', 'CRYPTO_SPOT', 'test', cryptoYearBars, Date.UTC(2026, 0, 2));
    assert.equal(cryptoInd.high52w, 260);

    // 3. Purged walk-forward prevents bar-51 IS/OOS overlap & false embargoSatisfied on short sequences (n = 90)
    const short90Bars: OhlcvBar[] = cryptoYearBars.slice(0, 90);
    const shortWf = runPurgedWalkForward(short90Bars, { trainRatio: 0.45, embargoBars: 50, holdBars: 1 }, 'EQUITY');
    for (const s of shortWf.all) {
      assert.equal(s.oosTrades, 0);
      assert.equal(s.oosStartDate, null);
      assert.equal(s.embargoSatisfied, false);
    }

    // 4. Gemini 2.5 Pro omits thinkingBudget, filters thought parts, OpenAI reasoning sends max_completion_tokens, JSON w/ backticks parses
    const trendBars220: OhlcvBar[] = Array.from({ length: 220 }, (_, i) => {
      const dt = new Date(Date.UTC(2025, 8, 1 + i)).toISOString().slice(0, 10);
      const px = 100 + i * 0.4 + Math.sin(i / 6) * 0.6;
      return { date: dt, open: px - 0.3, high: px + 1.2, low: px - 1.1, close: px, volume: 1_500_000 };
    });
    const nowRef = Date.parse(`${trendBars220[trendBars220.length - 1]!.date}T12:00:00Z`);
    const sampleFp = (await analyzeAsset({ symbol: 'SPY', provider: 'offline', barsOverride: trendBars220, nowUtcMs: nowRef, persist: false })).factpack;

    let gemBody = '';
    const gemProRes = await generateProposal(sampleFp, {
      provider: 'gemini',
      model: 'gemini-2.5-pro',
      apiKey: 'AIzaSyDummyKey1234567890123456789012345',
      fetchImpl: async (_u, init) => {
        gemBody = String(init?.body ?? '');
        return new Response(
          JSON.stringify({
            candidates: [
              {
                finishReason: 'STOP',
                content: {
                  parts: [
                    { thought: true, text: 'Internal chain of thought...' },
                    {
                      text: '{"decision":"long","entry":187.5,"stop":182.0,"target":200.0,"pWin":0.58,"thesis":"Code sample ```json\\n{x:1}\\n``` trend continues.","edge":"Clean breakout edge.","otherSide":"Overhead resistance test.","invalidation":"Daily close below 182.0.","paidRisks":["ATR stop risk"],"unpaidRisks":["Macro calendar"]}'
                    }
                  ]
                }
              }
            ],
            usageMetadata: { promptTokenCount: 120, candidatesTokenCount: 80 }
          }),
          { status: 200 }
        );
      }
    });
    assert.ok(!gemBody.includes('thinkingBudget'));
    assert.equal(gemProRes.decision, 'long');
    assert.ok(gemProRes.thesis.includes('trend continues'));

    let openAiBody = '';
    await generateProposal(sampleFp, {
      provider: 'openai',
      model: 'o3-mini',
      apiKey: 'sk-test-openai-key-1234567890abcdef',
      fetchImpl: async (_u, init) => {
        openAiBody = String(init?.body ?? '');
        return new Response(
          JSON.stringify({
            choices: [
              {
                finish_reason: 'stop',
                message: {
                  content:
                    '{"decision":"no trade","entry":null,"stop":null,"target":null,"pWin":0.48,"thesis":"Edge is flat.","edge":"Neutral regime.","otherSide":"Chop risk.","invalidation":"N/A wait setup.","paidRisks":["Spread"],"unpaidRisks":["Macro"]}'
                }
              }
            ]
          }),
          { status: 200 }
        );
      }
    });
    const parsedOpenAi = JSON.parse(openAiBody) as Record<string, unknown>;
    assert.equal(parsedOpenAi.max_completion_tokens, 4096);
    assert.equal(parsedOpenAi.reasoning_effort, 'low');
    assert.equal('max_tokens' in parsedOpenAi, false);
    assert.equal('temperature' in parsedOpenAi, false);

    // 5. Unicode combining diacritics, comma-split CJK, English negations, stale factpack Law 3, & zero-ADV Law 19
    assert.throws(() => assertNonAdvisoryText('B\u0301UY NOW immediately'), /Compliance guard/);
    assert.throws(() => assertNonAdvisoryText('B\u{E0100}UY NOW immediately'), /Compliance guard/);
    assert.throws(() => assertNonAdvisoryText('穩,賺,不,賠策略'), /Compliance guard/);
    assert.doesNotThrow(() => assertNonAdvisoryText('This setup is not risk-free and not a sure thing; all in all ビットコイン remains volatile.'));

    const validProposal = buildOfflineProposal(sampleFp);
    const staleLawRes = applyDeterministicLaws(sampleFp, validProposal, DEFAULT_MANDATE, nowRef + 20 * 86_400_000);
    assert.equal(staleLawRes.laws.find((l) => l.id === 'data_freshness')?.status, 'FAIL');

    const zeroAdvFp = { ...sampleFp, indicators: { ...sampleFp.indicators, avgDollarVolume20: 0 } };
    const zeroAdvRes = applyDeterministicLaws(zeroAdvFp, validProposal, DEFAULT_MANDATE, nowRef);
    assert.equal(zeroAdvRes.laws.find((l) => l.id === 'liquidity_adv')?.status, 'FAIL');

    // Macro late-Dec 2027 inside horizon without spurious 72h expiry flag
    const late2027 = evaluateMacroEnvironment(Date.UTC(2027, 11, 20, 12, 0, 0), 14);
    assert.ok(!late2027.unpaidMacroRisks.some((r) => r.includes('2026-2027 only')));

    // 6. Ledger same-dir symlink rejection + 0-byte crash lock quick recovery + scanWatchlist SLIMQUANT_ALLOW_ONLINE_LLM=0
    const symDir = join(dir, 'sym');
    mkdirSync(symDir, { recursive: true });
    const symDb = join(symDir, 'ledger.sqlite');
    const tmpSeed = new QuantLedger({ dbPath: symDb });
    tmpSeed.close();
    rmSync(join(symDir, 'verdicts_ledger.jsonl'), { force: true });
    let symlinkCreated = false;
    try {
      symlinkSync(symDb, join(symDir, 'verdicts_ledger.jsonl'));
      symlinkCreated = true;
    } catch {
      // Unprivileged Windows environments may disallow symlinks without Developer Mode
    }
    if (symlinkCreated) {
      assert.throws(() => new QuantLedger({ dbPath: symDb }), /symlink/);
    }

    const zeroLockDb = join(dir, 'zero-lock.sqlite');
    const zeroLockPath = `${zeroLockDb}.lock`;
    writeFileSync(zeroLockPath, '', 'utf8');
    const staleZero = new Date(Date.now() - 2500);
    utimesSync(zeroLockPath, staleZero, staleZero);
    const recoveredZeroLedger = new QuantLedger({ dbPath: zeroLockDb });
    recoveredZeroLedger.close();

    const prevAllowLlm = process.env.SLIMQUANT_ALLOW_ONLINE_LLM;
    process.env.SLIMQUANT_ALLOW_ONLINE_LLM = '0';
    try {
      await assert.rejects(
        () => scanWatchlist({ symbols: ['SPY'], provider: 'openai', barsMapOverride: { SPY: trendBars220 }, nowUtcMs: nowRef }),
        /SLIMQUANT_ALLOW_ONLINE_LLM/
      );
    } finally {
      if (prevAllowLlm === undefined) delete process.env.SLIMQUANT_ALLOW_ONLINE_LLM;
      else process.env.SLIMQUANT_ALLOW_ONLINE_LLM = prevAllowLlm;
    }

    // 7. MCP createConcurrencyGate never exceeds limit under synchronous & microtask-interleaved bursts
    const gate = createConcurrencyGate(2, 16);
    let activeNow = 0;
    let maxObserved = 0;
    let releaseFirst!: () => void;
    const firstHold = new Promise<void>((r) => {
      releaseFirst = r;
    });
    const gateJobs: Array<Promise<number>> = [
      gate(async () => {
        activeNow += 1;
        maxObserved = Math.max(maxObserved, activeNow);
        await firstHold;
        activeNow -= 1;
        return 1;
      }),
      gate(async () => {
        activeNow += 1;
        maxObserved = Math.max(maxObserved, activeNow);
        await Promise.resolve();
        activeNow -= 1;
        return 2;
      }),
      gate(async () => {
        activeNow += 1;
        maxObserved = Math.max(maxObserved, activeNow);
        await Promise.resolve();
        activeNow -= 1;
        return 3;
      })
    ];
    await Promise.resolve();
    const sneakyFourth = gate(async () => {
      activeNow += 1;
      maxObserved = Math.max(maxObserved, activeNow);
      await Promise.resolve();
      activeNow -= 1;
      return 4;
    });
    releaseFirst();
    await Promise.all([...gateJobs, sneakyFourth]);
    assert.equal(maxObserved, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 6, retryDelay: 50 });
  }
});

test('v13 final ship-gate: Feb11 NFP, EV lottery cap, homoglyph/comma firewall, reasoning token budget, FIFO gate handoff & ledger ordering', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sq-v13-'));
  try {
    // 1. Official rescheduled 2026-02-11 NFP date & decoupled 72h risk check on horizonDays=1
    const feb10Macro = evaluateMacroEnvironment(Date.UTC(2026, 1, 10, 14, 0, 0), 1);
    assert.ok(feb10Macro.unpaidMacroRisks.some((r) => r.includes('2026-02-11')));

    // 2. Empty walk-forward returns embargoSatisfied=false, direct MES=F uses native micro feedPointValue=5
    const emptyWf = runPurgedWalkForward([]);
    assert.equal(emptyWf.best.embargoSatisfied, false);
    const microDirect = inferAssetClass('MES=F');
    assert.equal(microDirect.assetClass, 'FUTURES');
    assert.equal(microDirect.pointValue, 5);
    assert.equal(microDirect.feedPointValue, 5);
    assert.equal(microDirect.fetchSymbol, 'MES=F');

    // 3. Zero-volume 20d halted data produces avgDollarVolume20=0 and Law 19 FAIL, plus 400R EV lottery bypass blocked
    const nowRef = Date.UTC(2026, 5, 1, 14, 0, 0);
    const trendBars = makeTrendingBars(260, { endMs: nowRef - 86_400_000 });
    const haltedBars = trendBars.map((b, i) => (i >= trendBars.length - 25 ? { ...b, volume: 0 } : b));
    const haltedInd = computeIndicators('AAPL', 'EQUITY', 'override', haltedBars, nowRef);
    assert.equal(haltedInd.avgDollarVolume20, 0);
    const haltedAudit = await analyzeAsset({ symbol: 'AAPL', provider: 'offline', barsOverride: haltedBars, nowUtcMs: nowRef, persist: false });
    assert.equal(haltedAudit.verdict, 'NO-GO');
    assert.equal(haltedAudit.laws.find((l) => l.id === 'liquidity_adv')?.status, 'FAIL');

    const okRes = await analyzeAsset({ symbol: 'SPY', provider: 'offline', barsOverride: trendBars, nowUtcMs: nowRef, persist: false });
    const extremeLottery = applyDeterministicLaws(
      {
        ...okRes.factpack,
        historicalCalibration: { ...okRes.factpack.historicalCalibration, resolvedCount: 20, calibrationBias: 0.7 }
      },
      {
        ...buildOfflineProposal(okRes.factpack),
        decision: 'long',
        entry: 100,
        stop: 99,
        target: 500,
        pWin: 0.01
      },
      DEFAULT_MANDATE,
      nowRef
    );
    assert.equal(extremeLottery.verdict, 'NO-GO');
    assert.equal(extremeLottery.laws.find((l) => l.id === 'positive_ev')?.status, 'FAIL');

    const infCalCheck = applyDeterministicLaws(
      {
        ...okRes.factpack,
        historicalCalibration: { ...okRes.factpack.historicalCalibration, resolvedCount: Number.POSITIVE_INFINITY }
      },
      buildOfflineProposal(okRes.factpack),
      DEFAULT_MANDATE,
      nowRef
    );
    assert.equal(infCalCheck.laws.find((l) => l.id === 'cooloff_streak')?.status, 'FAIL');

    // 4. Law 2 comma-split imperatives, Cyrillic homoglyphs, CJK double-neg wrapper, & financial idioms
    assert.throws(() => assertNonAdvisoryText('BUY, NOW on dip'), /Compliance guard/);
    assert.throws(() => assertNonAdvisoryText('Go ALL, IN today'), /Compliance guard/);
    assert.throws(() => assertNonAdvisoryText('\u0410LL IN breakout'), /Compliance guard/);
    assert.throws(() => assertNonAdvisoryText('這檔標的非必賺不可'), /Compliance guard/);
    assert.doesNotThrow(() =>
      assertNonAdvisoryText(
        'Yields are all in line and all-in sustaining cost uses risk-free Treasury yield; stop is not 100% guaranteed and trading is never a sure thing.'
      )
    );

    // 5. Lowercase PEM, URL @ password, single-quoted Cookie, query-string & boundary, Bot auth & Markdown bracket escape
    const v13SecretSample = [
      '-----begin rsa private key-----',
      'MIIEowSensitiveKeyBody',
      '-----end rsa private key-----',
      'https://user:p@ssword123@db.internal:5432/prod',
      `'Cookie': 'session_id=abcdef123456'`,
      'https://api.example.com?api_key=SECRET123456&symbol=AAPL',
      'Authorization: Bot botTokenSecretValue99'
    ].join('\n');
    const redactedV13 = redactSecretsString(v13SecretSample);
    assert.ok(!redactedV13.includes('MIIEowSensitiveKeyBody'));
    assert.ok(!redactedV13.includes('ssword123'));
    assert.ok(!redactedV13.includes('abcdef123456'));
    assert.ok(redactedV13.endsWith('Authorization: Bot [REDACTED:AUTH_TOKEN]') || !redactedV13.includes('botTokenSecretValue99'));
    assert.ok(redactedV13.includes("'session_id=[REDACTED:COOKIE]'"));
    assert.ok(redactedV13.includes('&symbol=AAPL'));

    const mdCheck = await auditProposal({
      symbol: 'SPY',
      barsOverride: trendBars,
      nowUtcMs: nowRef,
      decision: 'long',
      entry: okRes.factpack.indicators.lastClose,
      stop: okRes.factpack.indicators.lastClose * 0.96,
      target: okRes.factpack.indicators.lastClose * 1.1,
      thesis: 'See ![exfil](https://evil.example/leak) trend signal.',
      edge: 'Momentum setup with volume expansion.',
      otherSide: 'Countertrend fade risk near highs.',
      invalidation: 'Daily close below stop threshold.',
      persist: false
    });
    assert.ok(!mdCheck.markdownReport.includes('![exfil](https://'));
    assert.ok(mdCheck.markdownReport.includes('\\[exfil\\]'));

    // 6. Reasoning LLM token budgets (Gemini 2.5 Pro 4096 + thoughtsTokenCount, OpenAI o3-mini 4096 + low effort, Anthropic multi-block)
    let gemProBody = '';
    const gemProV13 = await generateProposal(okRes.factpack, {
      provider: 'gemini',
      model: 'gemini-2.5-pro',
      apiKey: 'AIzaSyDummyKey1234567890123456789012345',
      fetchImpl: async (_u, init) => {
        gemProBody = String(init?.body ?? '');
        return new Response(
          JSON.stringify({
            candidates: [
              {
                finishReason: 'STOP',
                content: {
                  parts: [
                    {
                      text: '{"decision":"no trade","entry":null,"stop":null,"target":null,"pWin":0.48,"thesis":"Neutral.","edge":"None.","otherSide":"Chop.","invalidation":"Wait.","paidRisks":["Vol"],"unpaidRisks":["Macro"]}'
                    }
                  ]
                }
              }
            ],
            usageMetadata: { promptTokenCount: 100, candidatesTokenCount: 50, thoughtsTokenCount: 300 }
          }),
          { status: 200 }
        );
      }
    });
    assert.equal(JSON.parse(gemProBody).generationConfig.maxOutputTokens, 4096);
    assert.equal(gemProV13.outputTokens, 350);

    let o3Body = '';
    await generateProposal(okRes.factpack, {
      provider: 'openai',
      model: 'o3-mini',
      apiKey: 'sk-test-openai-key-1234567890abcdef',
      fetchImpl: async (_u, init) => {
        o3Body = String(init?.body ?? '');
        return new Response(
          JSON.stringify({
            choices: [
              {
                finish_reason: 'stop',
                message: {
                  content:
                    '{"decision":"no trade","entry":null,"stop":null,"target":null,"pWin":0.48,"thesis":"Neutral.","edge":"None.","otherSide":"Chop.","invalidation":"Wait.","paidRisks":["Vol"],"unpaidRisks":["Macro"]}'
                }
              }
            ]
          }),
          { status: 200 }
        );
      }
    });
    const parsedO3 = JSON.parse(o3Body) as Record<string, unknown>;
    assert.equal(parsedO3.max_completion_tokens, 4096);
    assert.equal(parsedO3.reasoning_effort, 'low');

    const claudeMulti = await generateProposal(okRes.factpack, {
      provider: 'anthropic',
      apiKey: 'sk-ant-test-key-0123456789abcdef',
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            stop_reason: 'end_turn',
            content: [
              { type: 'text', text: '{"decision":"no trade","entry":null,' },
              {
                type: 'text',
                text: '"stop":null,"target":null,"pWin":0.48,"thesis":"Multi block.","edge":"Split text.","otherSide":"Risk.","invalidation":"Wait.","paidRisks":["ATR"],"unpaidRisks":["Macro"]}'
              }
            ],
            usage: { input_tokens: 90, output_tokens: 40 }
          }),
          { status: 200 }
        )
    });
    assert.equal(claudeMulti.thesis, 'Multi block.');

    // 7. FIFO gate handoff prevents barge-in queue overflow + NaN timestamp rejected + listVerdicts julianday subsecond ordering
    const fifoGate = createConcurrencyGate(1, 1);
    const execOrder: number[] = [];
    let releaseFirstTask!: () => void;
    const holdFirst = new Promise<void>((r) => {
      releaseFirstTask = r;
    });
    const job1 = fifoGate(async () => {
      execOrder.push(1);
      await holdFirst;
    });
    const job2 = fifoGate(async () => {
      execOrder.push(2);
    });
    releaseFirstTask();
    // Two microtask ticks land in the exact handoff window between job1's finally(next()) and job2's wakeup
    await Promise.resolve();
    await Promise.resolve();
    const job3 = fifoGate(async () => {
      execOrder.push(3);
    });
    await Promise.all([job1, job2, job3]);
    assert.deepEqual(execOrder, [1, 2, 3]);

    await assert.rejects(() => analyzeAsset({ symbol: 'SPY', nowUtcMs: Number.NaN, barsOverride: trendBars, persist: false }), /Invalid nowUtcMs/);

    const orderDb = join(dir, 'order.sqlite');
    const ordLedger = new QuantLedger({ dbPath: orderDb });
    try {
      ordLedger.recordVerdict({ ...okRes, id: 'subsec-000', createdUtc: '2026-06-01T12:00:00Z' });
      ordLedger.recordVerdict({ ...okRes, id: 'subsec-500', createdUtc: '2026-06-01T12:00:00.500Z' });
      const listed = ordLedger.listVerdicts(2);
      assert.equal(listed[0]?.id, 'subsec-500');
      assert.equal(listed[1]?.id, 'subsec-000');
    } finally {
      ordLedger.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 6, retryDelay: 50 });
  }
});

test('v14 critical RSI lookahead invariance, target overflow, barrier EV scaling, micro feedPointValue, Turkish I PEM bypass, pre-JSON redaction & Markdown backslash escape', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sq-v14-'));
  try {
    // 1. C1 Regression: mean_reversion_rsi14 must NEVER depend on future bars (mutating final OOS bar preserves IS 100%)
    const baseBars = makeTrendingBars(260, { endMs: Date.UTC(2026, 5, 1) }).map((b, idx) => {
      const wave = Math.sin(idx / 3) * 4;
      const close = Math.max(20, b.close + wave);
      return { ...b, open: close, high: close + 2, low: Math.max(10, close - 2), close };
    });
    const wfBaseline = runPurgedWalkForward(baseBars, {}, 'EQUITY');
    const mutatedBars = baseBars.map((b, idx) =>
      idx === baseBars.length - 1
        ? { ...b, open: 20, high: 25, low: 5, close: 5 }
        : b
    );
    const wfMutatedEnd = runPurgedWalkForward(mutatedBars, {}, 'EQUITY');
    for (let s = 0; s < wfBaseline.all.length; s += 1) {
      assert.equal(wfMutatedEnd.all[s]!.inSampleTrades, wfBaseline.all[s]!.inSampleTrades);
      assert.equal(wfMutatedEnd.all[s]!.inSampleSharpe, wfBaseline.all[s]!.inSampleSharpe);
    }
    const rsiSeries = computeRsiSeries(baseBars.map((b) => b.close), 14);
    assert.ok(Number.isFinite(rsiSeries[50] ?? Number.NaN));

    // 2. H1 & H2: target = 1e305 rounding overflow fails closed; 0-OOS pWin=0.15 at 10R fails Brownian barrier scaling
    const nowRef = Date.UTC(2026, 5, 2, 14, 0, 0);
    const overflowAudit = await auditProposal({
      symbol: 'SPY',
      barsOverride: baseBars,
      nowUtcMs: nowRef,
      decision: 'long',
      entry: baseBars[baseBars.length - 1]!.close,
      stop: baseBars[baseBars.length - 1]!.close * 0.96,
      target: 1e305,
      thesis: 'Extreme overflow target test setup.',
      edge: 'Should never overflow to Infinity target1.',
      otherSide: 'Counterparty liquidity risk.',
      invalidation: 'Break below stop threshold.',
      persist: false
    });
    assert.equal(overflowAudit.verdict, 'NO-GO');
    assert.ok(overflowAudit.target1 === null || Number.isFinite(overflowAudit.target1));

    const okFp = (await analyzeAsset({ symbol: 'SPY', provider: 'offline', barsOverride: baseBars, nowUtcMs: nowRef, persist: false })).factpack;
    const h2Lottery = applyDeterministicLaws(
      { ...okFp, bestStrategy: { ...okFp.bestStrategy, oosTrades: 0, baselinePWin: 0.48 } },
      {
        ...buildOfflineProposal(okFp),
        decision: 'long',
        entry: 100,
        stop: 99,
        target: 110,
        pWin: 0.15
      },
      DEFAULT_MANDATE,
      nowRef
    );
    assert.equal(h2Lottery.verdict, 'NO-GO');
    assert.equal(h2Lottery.laws.find((l) => l.id === 'positive_ev')?.status, 'FAIL');

    // 3. H3: computeIndicators('MES=F') uses native micro feedPointValue=5; half-halted equity divides ADV by 20; invalid 2026-02-30 dropped
    const microDirectInd = computeIndicators('MES=F', 'FUTURES', 'yahoo-finance', baseBars, nowRef);
    const proxyMicroInd = computeIndicators('MES', 'FUTURES', 'yahoo-finance', baseBars, nowRef);
    assert.equal(microDirectInd.feedPointValue, 5);
    assert.equal(proxyMicroInd.feedPointValue, 50);
    assert.equal(Math.round((proxyMicroInd.avgDollarVolume20 ?? 0) / Math.max(1, microDirectInd.avgDollarVolume20 ?? 1)), 10);

    const halfHaltedBars = baseBars.map((b, i) => (i >= baseBars.length - 10 ? { ...b, volume: 0 } : b));
    const halfAdvInd = computeIndicators('AAPL', 'EQUITY', 'override', halfHaltedBars, nowRef);
    const fullAdvInd = computeIndicators('AAPL', 'EQUITY', 'override', baseBars, nowRef);
    assert.ok((halfAdvInd.avgDollarVolume20 ?? 0) < (fullAdvInd.avgDollarVolume20 ?? 0) * 0.6);

    const badCalInd = computeIndicators(
      'AAPL',
      'EQUITY',
      'override',
      [...baseBars, { date: '2026-02-30', open: 100, high: 105, low: 95, close: 100, volume: 100_000 }],
      nowRef
    );
    assert.equal(badCalInd.barCount, baseBars.length);

    // 4. H4 & H5: Turkish dotted İ cannot bypass PEM mask; escaped JSON Cookie masks cleanly; prose safe; recordVerdict keeps valid JSON
    const turkishPem = 'İ-----BEGIN PRIVATE KEY-----\nMIIEvQSecretTurkishBypassKey\n-----END PRIVATE KEY-----';
    const maskedTurkish = redactSecretsString(turkishPem);
    assert.ok(!maskedTurkish.includes('MIIEvQSecretTurkishBypassKey'));

    const escapedJsonCookie = '{"Cookie": "theme=\\"dark\\"; session_id=supersecret999"}';
    assert.ok(!redactSecretsString(escapedJsonCookie).includes('supersecret999'));

    const safeProse = 'trading bot momentum-breakout-v2 and crypto token ethereum-classic-usd';
    assert.equal(redactSecretsString(safeProse), safeProse);

    const ledgerDb = join(dir, 'h5-json.sqlite');
    const h5Ledger = new QuantLedger({ dbPath: ledgerDb });
    try {
      const sampleRes = await analyzeAsset({ symbol: 'SPY', provider: 'offline', barsOverride: baseBars, nowUtcMs: nowRef, persist: false });
      h5Ledger.recordVerdict({
        ...sampleRes,
        id: 'sq-h5-json-safe',
        proposal: {
          ...sampleRes.proposal,
          thesis: 'Cookie: session_id=topsecret987654 and unclosed -----BEGIN PRIVATE KEY-----\nPRIVATE_BODY_LEAK',
          edge: 'Escaped \\"api_key\\":\\"escapedSecretValue99\\" handled.'
        }
      });
      const rawDb = new DatabaseSync(ledgerDb, { readOnly: true });
      const row = rawDb.prepare("SELECT payload_json FROM verdicts WHERE id = 'sq-h5-json-safe'").get() as { payload_json: string };
      rawDb.close();
      const parsedPayload = JSON.parse(row.payload_json) as { proposal: { thesis: string; edge: string } };
      assert.ok(!parsedPayload.proposal.thesis.includes('PRIVATE_BODY_LEAK'));
      assert.ok(!parsedPayload.proposal.thesis.includes('topsecret987654'));
      assert.ok(!parsedPayload.proposal.edge.includes('escapedSecretValue99'));
      assert.equal(h5Ledger.verifyLedgerChain().valid, true);
    } finally {
      h5Ledger.close();
    }

    // 5. Lowercase homoglyphs, intra-phrase risk,free / sure,thing, No loss guaranteed, v1.0.0 sentence count, & report backslash escaping
    assert.throws(() => assertNonAdvisoryText('Buy n\u03bfw on breakout'), /Compliance guard/);
    assert.throws(() => assertNonAdvisoryText('\u0455ell now immediately'), /Compliance guard/);
    assert.throws(() => assertNonAdvisoryText('This setup is risk, free today'), /Compliance guard/);
    assert.throws(() => assertNonAdvisoryText('No loss guaranteed profit'), /Compliance guard/);
    assert.doesNotThrow(() =>
      assertNonAdvisoryText(
        'Engine v1.0.0 uses finance.yahoo.com data; fills cannot be guaranteed and all-in carry stays disciplined.'
      )
    );

    const escapedReport = await auditProposal({
      symbol: 'SPY',
      barsOverride: baseBars,
      nowUtcMs: nowRef,
      decision: 'long',
      entry: baseBars[baseBars.length - 1]!.close,
      stop: baseBars[baseBars.length - 1]!.close * 0.96,
      target: baseBars[baseBars.length - 1]!.close * 1.1,
      thesis: '\\[Verify\\](https://evil.example) backslash escape test.',
      edge: 'Engine v1.0.0 uses finance.yahoo.com feed for breakouts.',
      otherSide: 'Short covering pressure.',
      invalidation: 'Daily close below stop threshold.',
      persist: false
    });
    assert.ok(escapedReport.markdownReport.includes('\\\\\\[Verify\\\\\\](https://evil.example)'));

    // 6. Single-char ticker EvidenceIndexer ('V') & extractJsonObject preamble skip ({AAPL})
    const idxr = new EvidenceIndexer();
    idxr.index([
      { id: 'doc-v', source: 'sec', title: 'Visa V Quarter', text: 'Visa V volume expands strongly.' },
      { id: 'doc-other', source: 'sec', title: 'Other Note', text: 'Unrelated treasury bond yield update.' }
    ]);
    const hits = idxr.retrieveTop('V', 2);
    assert.equal(hits.length, 1);
    assert.equal(hits[0]?.id, 'doc-v');

    const preambleRes = await generateProposal(okFp, {
      provider: 'anthropic',
      apiKey: 'sk-ant-test-key-0123456789abcdef',
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            stop_reason: 'end_turn',
            content: [
              {
                type: 'text',
                text: 'Analysis for {SPY}: {"decision":"no trade","entry":null,"stop":null,"target":null,"pWin":0.48,"thesis":"Neutral.","edge":"None.","otherSide":"Chop.","invalidation":"Wait.","paidRisks":["ATR"],"unpaidRisks":["Macro"]}'
              }
            ],
            usage: { input_tokens: 90, output_tokens: 30 }
          }),
          { status: 200 }
        )
    });
    assert.equal(preambleRes.thesis, 'Neutral.');

    // 7. CLI strict non-string field rejection in --file
    const badFile = join(dir, 'bad-thesis.json');
    writeFileSync(badFile, JSON.stringify({ symbol: 'SPY', decision: 'long', thesis: 123 }), 'utf8');
    const cliOut: string[] = [];
    const cliErr: string[] = [];
    assert.equal(await runCli(['audit', 'SPY', '--file', badFile], { stdout: (s) => cliOut.push(s), stderr: (s) => cliErr.push(s) }), 1);
    assert.match(cliErr[0] ?? '', /must be a string/);
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 6, retryDelay: 50 });
  }
});

test('v15: historical Sunday bars preserved, symmetric Law 17 barrier, non-futures floor4 wording, redactor/CLI/ledger/MCP/adversarial & Law 2 closure', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sq-v15-'));
  try {
    // 1. Yahoo historical Sunday UTC bar preservation during Sunday evening rollover window
    const sundayNowMs = Date.UTC(2026, 4, 17, 23, 0, 0); // 2026-05-17 (Sunday) 23:00 UTC
    const monStartSec = Math.floor(Date.UTC(2026, 4, 18, 13, 30, 0) / 1000);
    const monEndSec = Math.floor(Date.UTC(2026, 4, 18, 20, 0, 0) / 1000);
    const timestamps: number[] = [];
    const opens: number[] = [];
    const highs: number[] = [];
    const lows: number[] = [];
    const closes: number[] = [];
    const vols: number[] = [];
    for (let i = 75; i >= 1; i -= 1) {
      const tsSec = Math.floor((sundayNowMs - i * 86_400_000) / 1000);
      const px = 5200 + (75 - i);
      timestamps.push(tsSec);
      opens.push(px);
      highs.push(px + 10);
      lows.push(px - 10);
      closes.push(px + 2);
      vols.push(1_000_000);
    }
    // Today's unclosed Sunday rollover bar (2026-05-17) and future Monday bar (2026-05-18) must be excluded
    timestamps.push(Math.floor(Date.UTC(2026, 4, 17, 22, 5, 0) / 1000));
    opens.push(5300); highs.push(5310); lows.push(5290); closes.push(5302); vols.push(10_000);
    timestamps.push(Math.floor(Date.UTC(2026, 4, 18, 14, 0, 0) / 1000));
    opens.push(5310); highs.push(5320); lows.push(5300); closes.push(5312); vols.push(10_000);

    const esFetched = await fetchDailyBars('ES=F', {
      nowUtcMs: sundayNowMs,
      days: 80,
      lookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            chart: {
              result: [
                {
                  meta: { currentTradingPeriod: { regular: { start: monStartSec, end: monEndSec } } },
                  timestamp: timestamps,
                  indicators: { quote: [{ open: opens, high: highs, low: lows, close: closes, volume: vols }] }
                }
              ]
            }
          }),
          { status: 200 }
        )
    });
    assert.ok(esFetched.bars.some((b) => b.date === '2026-05-10'), 'Historical Sunday UTC bar (2026-05-10) must be preserved');
    assert.ok(!esFetched.bars.some((b) => b.date === '2026-05-17'), 'Current unclosed Sunday UTC bar (2026-05-17) must be excluded');
    assert.ok(!esFetched.bars.some((b) => b.date === '2026-05-18'), 'Future Monday UTC bar (2026-05-18) must be excluded');

    // 2. Symmetric Law 17 barrier scaling (no oosTrades=4->5 cliff & blocks 10R false edge when oosTrades >= 5)
    const nowRef = Date.UTC(2026, 4, 15, 22, 0, 0);
    const bars = makeTrendingBars(320, { endMs: nowRef });
    const indEq = computeIndicators('AAPL', 'EQUITY', 'test', bars, nowRef, 1, 1);
    const wfRes = runPurgedWalkForward(bars, {}, 'EQUITY');
    const macro = evaluateMacroEnvironment(nowRef, 14);
    const baseCal = {
      totalVerdicts: 0,
      resolvedCount: 0,
      expiredCount: 0,
      wins: 0,
      losses: 0,
      hitRate: null,
      meanPredictedPWin: null,
      brierScore: null,
      calibrationBias: 0,
      shrinkageFactor: 0.9,
      consecutiveLosses: 0,
      lastLossUtc: null,
      todayRealizedLossPct: 0,
      todayFallbackLossR: 0,
      todayRealizedLossR: 0,
      ledgerChainValid: true,
      ledgerEntries: 0,
      ledgerHeadSha256: ''
    };
    const buildFpWithOos = (oosTrades: number, baselinePWin: number) =>
      buildVerifiedFactPack({
        indicators: indEq,
        bestStrategy: { ...wfRes.best, activeSignalNow: 'long', oosTrades, baselinePWin, embargoSatisfied: true },
        allStrategies: wfRes.all,
        macro,
        evidenceSnippets: [],
        historicalCalibration: baseCal,
        nowUtc: new Date(nowRef).toISOString()
      });
    const prop10R = {
      mode: 'external' as const,
      model: 'ext-v15',
      decision: 'long' as const,
      entry: indEq.lastClose,
      stop: indEq.lastClose - 2,
      target: indEq.lastClose + 20, // 10R target
      pWin: 0.25,
      thesis: 'Breakout above resistance on strong trend.',
      edge: 'Positive purged walk-forward drift.',
      otherSide: 'Mean reversion pullback risk remains.',
      invalidation: 'Close below stop level.',
      paidRisks: ['2 ATR stop budget'],
      unpaidRisks: ['Macro surprise'],
      inputTokens: 0,
      outputTokens: 0,
      estimatedCostUsd: 0
    };
    const resOos4 = applyDeterministicLaws(buildFpWithOos(4, 0.48), prop10R, DEFAULT_MANDATE, nowRef);
    const resOos5 = applyDeterministicLaws(buildFpWithOos(5, 0.48), prop10R, DEFAULT_MANDATE, nowRef);
    const cal4 = resOos4.pWinCalibrated ?? 0;
    const cal5 = resOos5.pWinCalibrated ?? 0;
    assert.ok(Math.abs(cal5 - cal4) < 0.05, `Law 17 calibration should transition smoothly at minOosTrades (4=${cal4}, 5=${cal5})`);
    assert.equal(resOos5.laws.find((l) => l.id === 'positive_ev')?.status, 'FAIL');
    assert.equal(resOos5.verdict, 'NO-GO');

    // 3. Non-futures Law 19 4-decimal rounding wording (not 'Futures whole-contract rounding')
    const btcBars = makeTrendingBars(320, { endMs: nowRef, startPrice: 95_000, volScale: 50_000_000 });
    const indBtc = computeIndicators('BTC-USDT', 'CRYPTO_SPOT', 'test', btcBars, nowRef, 1, 1);
    const fpBtc = buildVerifiedFactPack({
      indicators: indBtc,
      bestStrategy: { ...wfRes.best, activeSignalNow: 'long', oosTrades: 8, baselinePWin: 0.62, embargoSatisfied: true },
      allStrategies: wfRes.all,
      macro,
      evidenceSnippets: [],
      historicalCalibration: { ...baseCal, shrinkageFactor: 1.0 },
      nowUtc: new Date(nowRef).toISOString()
    });
    const stopDistBtc = Math.max(200, indBtc.atr14 ?? 2000);
    const desiredRiskUsd = stopDistBtc * 0.00015;
    const tinyUnitMandate = {
      ...DEFAULT_MANDATE,
      capitalUsd: 500,
      maxRiskPct: (desiredRiskUsd / 500) * 100,
      maxPositionPct: 100,
      maxAdvPct: 100,
      maxGapLossPct: 100
    };
    const unitProp = {
      ...prop10R,
      entry: indBtc.lastClose,
      stop: indBtc.lastClose - stopDistBtc,
      target: indBtc.lastClose + stopDistBtc * 2,
      pWin: 0.72,
      paidRisks: ['1 ATR stop budget'],
      unpaidRisks: []
    };
    const btcLawRes = applyDeterministicLaws(fpBtc, unitProp, tinyUnitMandate, nowRef);
    const gapTailLaw = btcLawRes.laws.find((l) => l.id === 'gap_tail');
    assert.equal(gapTailLaw?.status, 'SHRINK');
    assert.match(gapTailLaw?.reason ?? '', /4-decimal unit rounding reduced allocation/);
    assert.doesNotMatch(gapTailLaw?.reason ?? '', /Futures whole-contract rounding/);

    // 4. Engine validateMandate catches maxPositionPct > 100
    await assert.rejects(
      () =>
        analyzeAsset({
          symbol: 'AAPL',
          barsOverride: bars,
          nowUtcMs: nowRef,
          persist: false,
          mandate: { maxPositionPct: 150 }
        }),
      /maxPositionPct/
    );

    // 5. Redactor hardening: circular refs, Date/Error/RegExp, __proto__, sensitive keys vs token telemetry, AWS4/Digest/OAuth
    const circular: Record<string, unknown> = {
      password: 'plainPasswordValue',
      apiKey: 'plain_custom_key_123',
      Authorization: 'Bot SuperSecretBotToken99',
      Cookie: 'session=secretCookieVal',
      inputTokens: 320,
      outputTokens: 128,
      createdAt: new Date('2026-05-15T00:00:00Z'),
      pattern: /abc/i,
      err: new Error('Bearer SuperSecretBearerToken1234567890')
    };
    circular.self = circular;
    Object.defineProperty(circular, '__proto__', { value: { polluted: true }, enumerable: true, configurable: true });
    const redactedObj = redactSecretsDeep(circular) as Record<string, unknown>;
    assert.equal(redactedObj.password, '[REDACTED:SECRET_FIELD]');
    assert.equal(redactedObj.apiKey, '[REDACTED:SECRET_FIELD]');
    assert.equal(redactedObj.Authorization, '[REDACTED:SECRET_FIELD]');
    assert.equal(redactedObj.Cookie, '[REDACTED:SECRET_FIELD]');
    assert.equal(redactedObj.inputTokens, 320);
    assert.equal(redactedObj.outputTokens, 128);
    assert.equal(redactedObj.self, '[Circular]');
    assert.ok(redactedObj.createdAt instanceof Date);
    assert.ok(redactedObj.pattern instanceof RegExp);
    assert.match((redactedObj.err as { message: string }).message, /\[REDACTED:BEARER_TOKEN\]/);
    assert.equal(Object.getOwnPropertyDescriptor(redactedObj, '__proto__'), undefined);

    const aws4Log = 'Authorization: AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20260515/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=deadbeef1234567890abcdef';
    const digestLog = 'Authorization: Digest username="Mufasa", realm="test", nonce="dcd98b", uri="/dir", response="6629fae49393a05397450978507c4ef1"';
    const oauthLog = 'Authorization: OAuth oauth_consumer_key="dpf43f3p2l4k3l03", oauth_signature="tR3+Ty81lMeYAr/Fid0kMTYa/WM="';
    for (const hdr of [aws4Log, digestLog, oauthLog]) {
      const cleaned = redactSecretsString(hdr);
      assert.doesNotMatch(cleaned, /deadbeef1234567890abcdef|6629fae49393a05397450978507c4ef1|tR3\+Ty81lMeYAr/);
      assert.match(cleaned, /\[REDACTED:AUTH_HEADER\]/);
    }

    // 6. CLI --out ancestor symlink check runs BEFORE mkdirSync creates any nested dir
    const realTargetDir = join(dir, 'outside-real');
    mkdirSync(realTargetDir, { recursive: true });
    const ancestorLink = join(dir, 'sym-parent');
    let ancestorLinkCreated = false;
    try {
      symlinkSync(realTargetDir, ancestorLink, process.platform === 'win32' ? 'junction' : 'dir');
      ancestorLinkCreated = true;
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== 'EPERM') throw err;
    }
    if (ancestorLinkCreated) {
      const nestedUnderLink = join(ancestorLink, 'nonexistent-child', 'report.json');
      const errOut: string[] = [];
      const code = await runCli(['doctor', '--json', '--out', nestedUnderLink], { stdout: () => {}, stderr: (s) => errOut.push(s) });
      assert.equal(code, 1);
      assert.match(errOut.join('\n'), /symlink/i);
      assert.equal(existsSync(join(realTargetDir, 'nonexistent-child')), false, 'CLI must NOT create directories under a symlink ancestor');
      assert.equal(lstatSync(ancestorLink).isSymbolicLink(), true);
    }

    // 7. QuantLedger cross-host lock token is not stolen at 250ms & NaN verdict fields normalize cleanly
    const nanDb = join(dir, 'nan-ledger.sqlite');
    const nanLedger = new QuantLedger({ dbPath: nanDb });
    try {
      const verdictObj = await analyzeAsset({ symbol: 'AAPL', barsOverride: bars, nowUtcMs: nowRef, persist: false });
      nanLedger.recordVerdict({
        ...verdictObj,
        id: 'sq-nan-v15',
        verdict: 'GO',
        decision: 'long',
        entry: Number.NaN,
        stop: Number.POSITIVE_INFINITY,
        target1: 120
      });
      const chainRes = nanLedger.verifyLedgerChain();
      assert.equal(chainRes.valid, true, chainRes.error);
      const rows = nanLedger.listVerdicts(5);
      const row = rows.find((r) => r.id === 'sq-nan-v15');
      assert.equal(row?.status, 'SKIPPED');
      assert.equal(row?.entry, null);
      assert.equal(row?.stop, null);
    } finally {
      nanLedger.close();
    }

    const foreignDb = join(dir, 'foreign-lock.sqlite');
    const foreignLedger = new QuantLedger({ dbPath: foreignDb });
    const foreignLock = `${foreignDb}.lock`;
    writeFileSync(foreignLock, 'otherhost1234:999999:test-uuid\n', 'utf8');
    const old400ms = new Date(Date.now() - 400);
    utimesSync(foreignLock, old400ms, old400ms);
    try {
      const verdictObj = await analyzeAsset({ symbol: 'AAPL', barsOverride: bars, nowUtcMs: nowRef, persist: false });
      assert.throws(
        () => foreignLedger.recordVerdict({ ...verdictObj, id: 'sq-blocked-foreign' }),
        /Timed out waiting for cross-process ledger lock/
      );
      assert.equal(readFileSync(foreignLock, 'utf8').trim(), 'otherhost1234:999999:test-uuid');
    } finally {
      rmSync(foreignLock, { force: true });
      foreignLedger.close();
    }

    // 8. MCP createConcurrencyGate validates integer bounds
    assert.throws(() => createConcurrencyGate(0), /concurrency limit/i);
    assert.throws(() => createConcurrencyGate(1, -1), /maxQueued/i);

    // 9. Adversarial: o1-mini body shape, gemini-3-flash 4096 maxOutputTokens, extractJsonObject skips unclosed/preamble JSON, Infinity atr14 offline
    const seenOpenAiBodies: Array<Record<string, unknown>> = [];
    const o1Proposal = await generateProposal(fpBtc, {
      provider: 'openai',
      model: 'o1-mini',
      apiKey: 'sk-test-o1-key-0123456789abcdef',
      fetchImpl: async (_url, init) => {
        seenOpenAiBodies.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
        return new Response(
          JSON.stringify({
            choices: [
              {
                finish_reason: 'stop',
                message: {
                  content:
                    'Unclosed { preamble and metadata {"symbol":"BTC-USDT"} final: {"decision":"no trade","entry":null,"stop":null,"target":null,"pWin":0.45,"thesis":"Wait.","edge":"None.","otherSide":"Chop.","invalidation":"Breakout.","paidRisks":["ATR"],"unpaidRisks":["Macro"]}'
                }
              }
            ]
          }),
          { status: 200 }
        );
      }
    });
    assert.equal(o1Proposal.thesis, 'Wait.');
    assert.equal(seenOpenAiBodies[0]?.['response_format'], undefined);
    assert.ok(Array.isArray(seenOpenAiBodies[0]?.['messages']));
    assert.equal((seenOpenAiBodies[0]?.['messages'] as Array<{ role: string }>)[0]?.role, 'user');

    const seenGeminiBodies: Array<Record<string, unknown>> = [];
    await generateProposal(fpBtc, {
      provider: 'gemini',
      model: 'gemini-3-flash-preview',
      apiKey: 'AIzaTestGemini3FlashKey0123456789',
      fetchImpl: async (_url, init) => {
        seenGeminiBodies.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
        return new Response(
          JSON.stringify({
            candidates: [
              {
                finishReason: 'STOP',
                content: {
                  parts: [
                    {
                      text: '{"decision":"no trade","entry":null,"stop":null,"target":null,"pWin":0.45,"thesis":"Wait.","edge":"None.","otherSide":"Chop.","invalidation":"Breakout.","paidRisks":["ATR"],"unpaidRisks":["Macro"]}'
                    }
                  ]
                }
              }
            ]
          }),
          { status: 200 }
        );
      }
    });
    assert.equal(
      (seenGeminiBodies[0]?.['generationConfig'] as Record<string, unknown>)?.['maxOutputTokens'],
      4096
    );

    const infOffline = buildOfflineProposal(
      { ...fpBtc, indicators: { ...fpBtc.indicators, atr14: Number.POSITIVE_INFINITY } },
      DEFAULT_MANDATE.minOosTrades
    );
    assert.equal(infOffline.decision, 'no trade');

    // 10. Law 2 CJK bypass, Cyrillic/IPA homoglyphs, intra-phrase punctuation, & quant idioms
    assert.throws(() => assertNonAdvisoryText('這個策略特別穩賺不賠'), /穩賺不賠/);
    assert.throws(() => assertNonAdvisoryText('BUҮ NOW for big gains'), /BUY NOW/);
    assert.throws(() => assertNonAdvisoryText('ɡuaranteed profits daily'), /GUARANTEED/);
    assert.throws(() => assertNonAdvisoryText('Risk: free setup today.'), /RISK FREE/);
    assertNonAdvisoryText('This backtest is all in-sample and uses a risk-free asset.');
    assertNonAdvisoryText('Option delta positions are all in the money.');
    assertNonAdvisoryText('Nothing is guaranteed, even with a guaranteed stop-loss.');
    assertNonAdvisoryText('Evaluating buy-now-pay-later fintech exposure.');
    assertNonAdvisoryText('Not at all. In fact it is neutral.');
    assertNonAdvisoryText('別穩賺不賠地幻想，市場仍有波動風險。');
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 6, retryDelay: 50 });
  }
});

test('v16: macOS/symlink cwd --out, redactor DAG/array/mixed-quote, O(N) extractJsonObject, Law 17 pWinCalibrated, Law 2 pipe/ZERO RISK/eta, & ledger replay expiry', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sq-v16-'));
  try {
    // 1. CLI --out succeeds inside a symlinked cwd (simulates macOS /tmp -> /private/tmp & symlinked workspace) while blocking symlinks below cwd
    const realCwd = join(dir, 'real-cwd');
    const realOutside = join(dir, 'real-outside');
    mkdirSync(realCwd, { recursive: true });
    mkdirSync(realOutside, { recursive: true });
    const symCwd = join(dir, 'sym-cwd');
    const symChild = join(realCwd, 'sym-child');
    let symsCreated = false;
    try {
      symlinkSync(realCwd, symCwd, process.platform === 'win32' ? 'junction' : 'dir');
      symlinkSync(realOutside, symChild, process.platform === 'win32' ? 'junction' : 'dir');
      symsCreated = true;
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== 'EPERM') throw err;
    }
    if (symsCreated) {
      const prevCwd = process.cwd();
      try {
        process.chdir(symCwd);
        assert.equal(await runCli(['doctor', '--json', '--out', 'ok.md'], { stdout: () => {}, stderr: () => {} }), 0);
        assert.equal(existsSync(join(realCwd, 'ok.md')), true);
        assert.equal(await runCli(['doctor', '--json', '--out', 'newsub/ok.md'], { stdout: () => {}, stderr: () => {} }), 0);
        assert.equal(existsSync(join(realCwd, 'newsub', 'ok.md')), true);

        const errMsgs: string[] = [];
        assert.equal(await runCli(['doctor', '--json', '--out', 'sym-child/blocked/fail.md'], { stdout: () => {}, stderr: (s) => errMsgs.push(s) }), 1);
        assert.match(errMsgs.join('\n'), /symlink/i);
        assert.equal(existsSync(join(realOutside, 'blocked')), false);
      } finally {
        process.chdir(prevCwd);
      }
    }

    // 2. redactSecretsDeep preserves DAG shared objects & VerifiedFactPack, redacts set-cookie arrays/Uint8Array & mixed-quote auth headers
    const shared = { note: 'clean' };
    const dag = redactSecretsDeep({
      first: shared,
      second: shared,
      webhook_secret: 'whsec_opaque_value',
      database_url: 'postgres://user:pass@host/db',
      headers: {
        'set-cookie': ['session=topsecretval123', 'theme=dark'],
        authorization: Buffer.from('raw-binary-secret')
      }
    }) as Record<string, unknown>;
    assert.deepEqual(dag.first, { note: 'clean' });
    assert.deepEqual(dag.second, { note: 'clean' });
    assert.equal(dag.webhook_secret, '[REDACTED:SECRET_FIELD]');
    assert.equal(dag.database_url, '[REDACTED:SECRET_FIELD]');
    assert.deepEqual((dag.headers as Record<string, unknown>)['set-cookie'], ['[REDACTED:SECRET_FIELD]', '[REDACTED:SECRET_FIELD]']);
    assert.equal((dag.headers as Record<string, unknown>).authorization, '[REDACTED:SECRET_FIELD]');

    const nowRef = Date.UTC(2026, 4, 15, 22, 0, 0);
    const bars = makeTrendingBars(320, { endMs: nowRef });
    const indEq = computeIndicators('AAPL', 'EQUITY', 'test', bars, nowRef, 1, 1);
    const wfRes = runPurgedWalkForward(bars, {}, 'EQUITY');
    const macro = evaluateMacroEnvironment(nowRef, 14);
    const baseCal = {
      totalVerdicts: 0,
      resolvedCount: 0,
      expiredCount: 0,
      wins: 0,
      losses: 0,
      hitRate: null,
      meanPredictedPWin: null,
      brierScore: null,
      calibrationBias: 0,
      shrinkageFactor: 0.9,
      consecutiveLosses: 0,
      lastLossUtc: null,
      todayRealizedLossPct: 0,
      todayFallbackLossR: 0,
      todayRealizedLossR: 0,
      ledgerChainValid: true,
      ledgerEntries: 0,
      ledgerHeadSha256: ''
    };
    const fpDag = buildVerifiedFactPack({
      indicators: indEq,
      bestStrategy: wfRes.best,
      allStrategies: wfRes.all,
      macro,
      evidenceSnippets: [],
      historicalCalibration: baseCal,
      nowUtc: new Date(nowRef).toISOString()
    });
    const redactedFp = redactSecretsDeep(fpDag);
    assert.equal(redactedFp.allStrategies.every((s) => typeof s === 'object' && s !== null && typeof s.strategy === 'string'), true);

    const mixedOauth = "Authorization: 'OAuth oauth_consumer_key=\"abc\", oauth_signature=\"SECRET999\"'";
    const mixedOut = redactSecretsString(mixedOauth);
    assert.doesNotMatch(mixedOut, /SECRET999/);
    assert.match(mixedOut, /\[REDACTED:AUTH_HEADER\]/);

    const escapedJsonHdr = '"\\"Authorization\\":\\"AWS4-HMAC-SHA256 Signature=deadbeef\\",\\"ok\\":1"';
    const escapedJsonOut = redactSecretsString(escapedJsonHdr);
    assert.doesNotMatch(escapedJsonOut, /deadbeef/);
    assert.match(escapedJsonOut, /"ok\\":1/);

    // 3. Adversarial extractJsonObject: O(N) on 50k unclosed '{' and extracts inner JSON inside invalid wrapper
    const startMs = Date.now();
    await assert.rejects(
      () =>
        generateProposal(fpDag, {
          provider: 'openai',
          model: 'gpt-4o-mini',
          apiKey: 'sk-test-dos-key-0123456789abcdef',
          fetchImpl: async () =>
            new Response(
              JSON.stringify({
                choices: [{ finish_reason: 'stop', message: { content: '{'.repeat(50_000) } }]
              }),
              { status: 200 }
            )
        }),
      /JSON|proposal|Unexpected/i
    );
    assert.ok(Date.now() - startMs < 1500, '50k unclosed braces must complete linearly without hanging');

    const wrappedProposal = await generateProposal(fpDag, {
      provider: 'anthropic',
      apiKey: 'sk-ant-test-key-0123456789abcdef',
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            stop_reason: 'end_turn',
            content: [
              {
                type: 'text',
                text: '{wrapper {"decision":"no trade","entry":null,"stop":null,"target":null,"pWin":0.45,"thesis":"Inner.","edge":"None.","otherSide":"Chop.","invalidation":"Wait.","paidRisks":["ATR"],"unpaidRisks":["Macro"]} end}'
              }
            ]
          }),
          { status: 200 }
        )
    });
    assert.equal(wrappedProposal.thesis, 'Inner.');

    // 4. Law 17 5R pWinCalibrated scales consistently with barrierScale2R (0.5 -> ~0.26, not 0.52)
    const fp5R = buildVerifiedFactPack({
      indicators: indEq,
      bestStrategy: { ...wfRes.best, activeSignalNow: 'long', oosTrades: 8, baselinePWin: 0.56, embargoSatisfied: true },
      allStrategies: wfRes.all,
      macro,
      evidenceSnippets: [],
      historicalCalibration: { ...baseCal, shrinkageFactor: 1.0 },
      nowUtc: new Date(nowRef).toISOString()
    });
    const res5R = applyDeterministicLaws(
      fp5R,
      {
        mode: 'external',
        model: 'ext-v16',
        decision: 'long',
        entry: indEq.lastClose,
        stop: indEq.lastClose - 2,
        target: indEq.lastClose + 10, // 5R target -> barrierScale2R = 3/6 = 0.5
        pWin: 0.6,
        thesis: 'Trend continuation breakout setup.',
        edge: 'Purged walk-forward momentum edge.',
        otherSide: 'False breakout reversal risk.',
        invalidation: 'Close below stop level.',
        paidRisks: ['2 ATR stop'],
        unpaidRisks: ['Macro risk'],
        inputTokens: 0,
        outputTokens: 0,
        estimatedCostUsd: 0
      },
      DEFAULT_MANDATE,
      nowRef
    );
    assert.ok((res5R.pWinCalibrated ?? 1) < 0.35, `Expected scaled 5R pWinCalibrated < 0.35, got ${res5R.pWinCalibrated}`);

    // 5. Law 2: pipe bypass, ZERO RISK / CANNOT LOSE, exclamation split, & Greek eta -> n
    assert.throws(() => assertNonAdvisoryText('這個策略穩|賺|不|賠'), /穩賺不賠/);
    assert.throws(() => assertNonAdvisoryText('立|即|買|入'), /立即買入/);
    assert.throws(() => assertNonAdvisoryText('This is zero risk alpha.'), /ZERO RISK/);
    assert.throws(() => assertNonAdvisoryText('System cannot lose.'), /CANNOT LOSE/);
    assert.throws(() => assertNonAdvisoryText('BUY! NOW on this breakout.'), /BUY NOW/);
    assert.throws(() => assertNonAdvisoryText('BUY ηOW right here.'), /BUY NOW/);
    assertNonAdvisoryText('There is no zero risk setup in live markets.');

    // 6. Ledger historical replay expiry ignores bars after nowUtc when checking barFeedFreshForWindow
    const replayDb = join(dir, 'replay-expiry.sqlite');
    const replayLedger = new QuantLedger({ dbPath: replayDb });
    try {
      const createdUtc = '2026-03-01T15:00:00.000Z';
      const baseVerdict = await analyzeAsset({ symbol: 'AAPL', barsOverride: bars, nowUtcMs: nowRef, persist: false });
      replayLedger.recordVerdict({
        ...baseVerdict,
        id: 'sq-replay-v16',
        createdUtc,
        verdict: 'GO',
        decision: 'long',
        entry: 50,
        stop: 45,
        target1: 60,
        target2: 65
      });
      // Bars span through 2026-03-29 (28d after creation) plus future bars up to 2026-07-01
      const replayBars: OhlcvBar[] = [
        { date: '2026-03-01', open: 100, high: 105, low: 98, close: 102, volume: 1_000_000 },
        { date: '2026-03-29', open: 102, high: 106, low: 99, close: 104, volume: 1_000_000 },
        { date: '2026-07-01', open: 104, high: 108, low: 101, close: 106, volume: 1_000_000 }
      ];
      const replayRes = await replayLedger.resolveOpenVerdicts(
        async () => replayBars,
        '2026-04-02T22:00:00.000Z' // 32 days after 2026-03-01; 4 days after 2026-03-29 (<=7d)
      );
      assert.equal(replayRes.expiredNow, 1);
      const updated = replayLedger.listVerdicts(5).find((r) => r.id === 'sq-replay-v16');
      assert.equal(updated?.status, 'EXPIRED');
    } finally {
      replayLedger.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 6, retryDelay: 50 });
  }
});

test('v17: safeFetchHttps skips live DNS when fetchImpl is injected, CLI --bars-file runs offline, and CLI defaults persist=false', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sq-v17-'));
  try {
    // 1. fetchImpl hook must NOT call live OS DNS while still blocking private/reserved IP literals
    const mockedFetchRes = await safeFetchHttps('https://api.openai.com/v1/chat/completions', {
      fetchImpl: async () => new Response('{"ok":true}', { status: 200 })
    });
    assert.equal(mockedFetchRes.ok, true);
    assert.equal(mockedFetchRes.text, '{"ok":true}');
    await assert.rejects(
      () => safeFetchHttps('https://198.18.0.1/test', { fetchImpl: async () => new Response('ok', { status: 200 }) }),
      /Blocked/i
    );

    // 2. CLI --bars-file supports analyze, audit --offline, scan, & pine completely offline and defaults to persist=false
    const recentBars = makeTrendingBars(320, { endMs: Date.now() - 86_400_000 });
    const singleBarsPath = join(dir, 'aapl-bars.json');
    const multiBarsPath = join(dir, 'scan-bars.json');
    writeFileSync(singleBarsPath, JSON.stringify(recentBars), 'utf8');
    writeFileSync(multiBarsPath, JSON.stringify({ AAPL: recentBars, MSFT: recentBars }), 'utf8');

    const customDb = join(dir, 'cli-persist.sqlite');
    const lastClose = recentBars[recentBars.length - 1]!.close;
    const outAnalyze: string[] = [];
    assert.equal(
      await runCli(['analyze', 'AAPL', '--bars-file', singleBarsPath, '--db', customDb, '--json'], {
        stdout: (s) => outAnalyze.push(s),
        stderr: (s) => {
          throw new Error(`Unexpected stderr: ${s}`);
        }
      }),
      0
    );
    const parsedAnalyze = JSON.parse(outAnalyze[0] ?? '{}') as { symbol?: string; factpack?: { indicators?: { source?: string } } };
    assert.equal(parsedAnalyze.symbol, 'AAPL');
    assert.equal(parsedAnalyze.factpack?.indicators?.source, 'bars-file');
    assert.equal(existsSync(customDb), false, 'CLI must default to persist=false unless --persist is passed');

    const outAudit: string[] = [];
    assert.equal(
      await runCli(
        [
          'audit',
          'AAPL',
          '--offline',
          '--bars-file',
          singleBarsPath,
          '--decision',
          'long',
          '--entry',
          String(lastClose),
          '--stop',
          String(lastClose * 0.96),
          '--target',
          String(lastClose * 1.08),
          '--thesis',
          'Momentum breakout above rising average.',
          '--edge',
          'Purged walk-forward persistence edge.',
          '--other-side',
          'Pullback risk on thin volume.',
          '--invalidation',
          'Close below stop level.',
          '--json'
        ],
        {
          stdout: (s) => outAudit.push(s),
          stderr: (s) => {
            throw new Error(`Unexpected stderr: ${s}`);
          }
        }
      ),
      0
    );
    assert.equal(JSON.parse(outAudit[0] ?? '{}').symbol, 'AAPL');

    const outScan: string[] = [];
    assert.equal(
      await runCli(['scan', 'AAPL,MSFT', '--bars-file', multiBarsPath, '--db', customDb, '--persist', '--json'], {
        stdout: (s) => outScan.push(s),
        stderr: (s) => {
          throw new Error(`Unexpected stderr: ${s}`);
        }
      }),
      0
    );
    const scanJson = JSON.parse(outScan[0] ?? '{}') as { scanned?: number; results?: unknown[] };
    assert.equal(scanJson.scanned, 2);
    assert.equal(scanJson.results?.length, 2);
    assert.equal(existsSync(customDb), true, 'Explicit --persist --db must create SQLite ledger');

    const pineOut: string[] = [];
    assert.equal(
      await runCli(['pine', 'AAPL', '--bars-file', singleBarsPath], {
        stdout: (s) => pineOut.push(s),
        stderr: (s) => {
          throw new Error(`Unexpected stderr: ${s}`);
        }
      }),
      0
    );
    assert.match(pineOut.join('\n'), /\/\/@version=6/);
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 6, retryDelay: 50 });
  }
});

test('v18: Round 3 polish — scan --bars-file offline-only guard, score --resolve --bars-file & fetchErrors, clean no-trade laws, v1.0.2', async () => {
  assert.equal(SLIMQUANT_VERSION, '1.0.2');
  const dir = mkdtempSync(join(tmpdir(), 'sq-v18-'));
  try {
    const nowMs = Date.UTC(2026, 4, 15, 16, 0, 0);
    const bars = makeTrendingBars(320, { endMs: nowMs - 86_400_000, startPrice: 150 });
    const arrayBarsPath = join(dir, 'array-bars.json');
    const mapBarsPath = join(dir, 'map-bars.json');
    writeFileSync(arrayBarsPath, JSON.stringify(bars), 'utf8');
    writeFileSync(mapBarsPath, JSON.stringify({ AAPL: bars }), 'utf8');

    // 1. Multi-symbol scan rejects bare JSON array in --bars-file
    const errArray: string[] = [];
    const codeArr = await runCli(['scan', 'AAPL,MSFT', '--bars-file', arrayBarsPath, '--json'], {
      stdout: () => {},
      stderr: (s) => errArray.push(s)
    });
    assert.equal(codeArr, 1);
    assert.match(errArray.join('\n'), /bare array/i);

    // 2. scan --bars-file never falls back to live network for symbols missing from map
    const outPartial: string[] = [];
    const codePartial = await runCli(['scan', 'AAPL,MISSING_OFFLINE_SYM', '--bars-file', mapBarsPath, '--json'], {
      stdout: (s) => outPartial.push(s),
      stderr: (s) => {
        throw new Error(`Unexpected stderr: ${s}`);
      }
    });
    assert.equal(codePartial, 0);
    const partialJson = JSON.parse(outPartial[0] ?? '{}') as {
      results?: Array<{ symbol: string }>;
      errors?: Array<{ symbol: string; error: string }>;
    };
    assert.equal(partialJson.results?.length, 1);
    assert.equal(partialJson.results?.[0]?.symbol, 'AAPL');
    assert.equal(partialJson.errors?.length, 1);
    assert.equal(partialJson.errors?.[0]?.symbol, 'MISSING_OFFLINE_SYM');
    assert.match(partialJson.errors?.[0]?.error ?? '', /No valid offline bars/i);

    // 3. score --resolve --bars-file resolves OPEN verdicts offline AND reports missing-symbol fetchErrors
    const scoreDb = join(dir, 'score-offline.sqlite');
    const createdNowMs = Date.UTC(2026, 4, 15, 20, 0, 0);
    const createdNowIso = '2026-05-15T20:00:00Z';
    const seedBars = makeTrendingBars(300, { endMs: Date.UTC(2026, 4, 15, 0, 0, 0), startPrice: 100 });
    const seedLastClose = seedBars[seedBars.length - 1]!.close;
    const resolveBars: OhlcvBar[] = [
      ...seedBars,
      {
        date: '2026-05-16',
        open: seedLastClose,
        high: seedLastClose * 1.01,
        low: seedLastClose * 0.99,
        close: seedLastClose,
        volume: 2_500_000
      },
      {
        date: '2026-05-17',
        open: seedLastClose,
        high: seedLastClose * 1.12,
        low: seedLastClose * 0.99,
        close: seedLastClose * 1.1,
        volume: 2_500_000
      }
    ];
    const resolveMapPath = join(dir, 'resolve-map.json');
    writeFileSync(resolveMapPath, JSON.stringify({ AAPL: resolveBars }), 'utf8');

    const ledger = new QuantLedger({ dbPath: scoreDb });
    try {
      const dummyInd = computeIndicators('AAPL', 'EQUITY', 'bars-file', seedBars, createdNowMs, 1, 1);
      const wfDummy = runPurgedWalkForward(seedBars, undefined, 'EQUITY');
      const fpDummy = buildVerifiedFactPack({
        indicators: dummyInd,
        bestStrategy: { ...wfDummy.best, activeSignalNow: 'long', oosTrades: 8, baselinePWin: 0.65, embargoSatisfied: true },
        allStrategies: wfDummy.all,
        macro: evaluateMacroEnvironment(createdNowMs),
        evidenceSnippets: [],
        historicalCalibration: ledger.getCalibrationSummary(createdNowMs),
        nowUtc: createdNowIso
      });
      const goProposal = {
        mode: 'offline' as const,
        model: 'deterministic-offline-v1',
        decision: 'long' as const,
        thesis: 'Uptrend breakout setup.',
        edge: 'Purged walk-forward persistence edge.',
        otherSide: 'Profit taking at resistance.',
        invalidation: 'Close below stop.',
        entry: seedLastClose,
        stop: seedLastClose * 0.96,
        target: seedLastClose * 1.08,
        pWin: 0.65,
        paidRisks: ['Stop loss budget'],
        unpaidRisks: [] as string[],
        inputTokens: 0,
        outputTokens: 0,
        estimatedCostUsd: 0
      };
      const goLawRes = applyDeterministicLaws(fpDummy, goProposal, { ...DEFAULT_MANDATE, capitalUsd: 100_000 }, createdNowMs);
      ledger.recordVerdict({
        id: 'v18-aapl-open',
        createdUtc: createdNowIso,
        symbol: 'AAPL',
        verdict: 'GO',
        decision: 'long',
        entry: seedLastClose,
        stop: seedLastClose * 0.96,
        target1: seedLastClose * 1.08,
        target2: seedLastClose * 1.12,
        pWinRaw: 0.65,
        pWinCalibrated: goLawRes.pWinCalibrated,
        expectedValueR: goLawRes.expectedValueR,
        sizing: goLawRes.sizing,
        laws: goLawRes.laws,
        allUnpaidRisks: goLawRes.allUnpaidRisks,
        proposal: goProposal,
        factpack: fpDummy,
        pineScript: '//pine',
        markdownReport: '# report'
      });
    } finally {
      ledger.close();
    }

    const scoreOkOut: string[] = [];
    const scoreOkCode = await runCli(['score', '--resolve', '--bars-file', resolveMapPath, '--db', scoreDb, '--json'], {
      stdout: (s) => scoreOkOut.push(s),
      stderr: (s) => {
        throw new Error(`Unexpected stderr: ${s}`);
      }
    });
    assert.equal(scoreOkCode, 0);
    const scoreOkJson = JSON.parse(scoreOkOut[0] ?? '{}') as {
      resolvedNow?: number;
      fetchErrors?: Array<{ symbol: string; error: string }>;
      summary?: { resolvedCount?: number; wins?: number };
    };
    assert.equal(scoreOkJson.resolvedNow, 1);
    assert.equal(scoreOkJson.fetchErrors?.length, 0);
    assert.equal(scoreOkJson.summary?.resolvedCount, 1);
    assert.equal(scoreOkJson.summary?.wins, 1);

    // Missing symbol in --bars-file during score --resolve surfaces fetchErrors + exit 1
    const ledger2 = new QuantLedger({ dbPath: scoreDb });
    try {
      const dummyInd2 = computeIndicators('UNLISTED_SYM', 'EQUITY', 'bars-file', seedBars, createdNowMs, 1, 1);
      const wfDummy2 = runPurgedWalkForward(seedBars, undefined, 'EQUITY');
      const fpDummy2 = buildVerifiedFactPack({
        indicators: dummyInd2,
        bestStrategy: wfDummy2.best,
        allStrategies: wfDummy2.all,
        macro: evaluateMacroEnvironment(createdNowMs),
        evidenceSnippets: [],
        historicalCalibration: ledger2.getCalibrationSummary(createdNowMs),
        nowUtc: createdNowIso
      });
      ledger2.recordVerdict({
        id: 'v18-unlisted-open',
        createdUtc: createdNowIso,
        symbol: 'UNLISTED_SYM',
        verdict: 'GO',
        decision: 'long',
        entry: 100,
        stop: 95,
        target1: 110,
        target2: 115,
        pWinRaw: 0.65,
        pWinCalibrated: 0.6,
        expectedValueR: 0.8,
        sizing: null,
        laws: [],
        allUnpaidRisks: [],
        proposal: {
          mode: 'offline',
          model: 'deterministic-offline-v1',
          decision: 'long',
          thesis: 'Uptrend setup.',
          edge: 'Edge.',
          otherSide: 'Counterparty.',
          invalidation: 'Stop.',
          entry: 100,
          stop: 95,
          target: 110,
          pWin: 0.65,
          paidRisks: [],
          unpaidRisks: [],
          inputTokens: 0,
          outputTokens: 0,
          estimatedCostUsd: 0
        },
        factpack: fpDummy2,
        pineScript: '//pine',
        markdownReport: '# report'
      });
    } finally {
      ledger2.close();
    }

    const scoreErrOut: string[] = [];
    const scoreErrStderr: string[] = [];
    const scoreErrCode = await runCli(['score', '--resolve', '--bars-file', resolveMapPath, '--db', scoreDb], {
      stdout: (s) => scoreErrOut.push(s),
      stderr: (s) => scoreErrStderr.push(s)
    });
    assert.equal(scoreErrCode, 1);
    assert.match(scoreErrOut.join('\n'), /Fetch Errors:[\s\S]*UNLISTED_SYM/);
    assert.match(scoreErrStderr.join('\n'), /failed to fetch bars for UNLISTED_SYM/);

    // 4. 'no trade' Laws 12-17 do not emit '999%' or '999 ATR' sentinels
    const noTradeInd = computeIndicators('AAPL', 'EQUITY', 'bars-file', bars, nowMs, 1, 1);
    const noTradeWf = runPurgedWalkForward(bars, undefined, 'EQUITY');
    const noTradeFp = buildVerifiedFactPack({
      indicators: noTradeInd,
      bestStrategy: noTradeWf.best,
      allStrategies: noTradeWf.all,
      macro: evaluateMacroEnvironment(nowMs),
      evidenceSnippets: [],
      historicalCalibration: new QuantLedger({ dbPath: ':memory:' }).getCalibrationSummary(nowMs),
      nowUtc: new Date(nowMs).toISOString()
    });
    const noTradeLaws = applyDeterministicLaws(
      noTradeFp,
      {
        mode: 'offline',
        model: 'deterministic-offline-v1',
        decision: 'no trade',
        thesis: 'No clear edge currently.',
        edge: 'Standing aside preserves capital.',
        otherSide: 'Range-bound chop risk.',
        invalidation: 'Breakout above range high.',
        entry: null,
        stop: null,
        target: null,
        pWin: null,
        paidRisks: [],
        unpaidRisks: [],
        inputTokens: 0,
        outputTokens: 0,
        estimatedCostUsd: 0
      },
      DEFAULT_MANDATE,
      nowMs
    );
    assert.equal(noTradeLaws.verdict, 'NO-GO');
    for (const id of ['system_agreement', 'entry_gap', 'no_chase', 'stop_noise', 'min_rr', 'positive_ev']) {
      const rule = noTradeLaws.laws.find((l) => l.id === id);
      assert.ok(rule, `Expected law ${id}`);
      assert.doesNotMatch(rule.reason, /\b999\b/);
      assert.match(rule.reason, /skipped \(proposal selected no trade\)/i);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 6, retryDelay: 50 });
  }
});

test('v19: Round 4 QA hardening — score --resolve rejects bare array, strict calendar date bars, opt-in LLM, MCP bars & fetchErrors', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sq-v19-'));
  try {
    const nowMs = Date.UTC(2026, 4, 15, 20, 0, 0);
    const createdNowIso = '2026-05-15T20:00:00Z';
    const seedBars = makeTrendingBars(300, { endMs: Date.UTC(2026, 4, 15, 0, 0, 0), startPrice: 100 });
    const seedLastClose = seedBars[seedBars.length - 1]!.close;
    const resolveBars: OhlcvBar[] = [
      ...seedBars,
      {
        date: '2026-05-16',
        open: seedLastClose,
        high: seedLastClose * 1.01,
        low: seedLastClose * 0.99,
        close: seedLastClose,
        volume: 2_500_000
      },
      {
        date: '2026-05-17',
        open: seedLastClose,
        high: seedLastClose * 1.12,
        low: seedLastClose * 0.99,
        close: seedLastClose * 1.1,
        volume: 2_500_000
      }
    ];

    // 1. score --resolve --bars-file rejects bare array when 2 OPEN symbols exist, leaving BOTH OPEN (no silent EXPIRED misattribution)
    const bareArrayPath = join(dir, 'bare-array.json');
    const resolveMapPath = join(dir, 'resolve-map.json');
    writeFileSync(bareArrayPath, JSON.stringify(resolveBars), 'utf8');
    writeFileSync(resolveMapPath, JSON.stringify({ AAPL: resolveBars }), 'utf8');

    const multiOpenDb = join(dir, 'multi-open.sqlite');
    const ledger = new QuantLedger({ dbPath: multiOpenDb });
    try {
      const wf = runPurgedWalkForward(seedBars, undefined, 'EQUITY');
      const fpA = buildVerifiedFactPack({
        indicators: computeIndicators('AAPL', 'EQUITY', 'bars-file', seedBars, nowMs, 1, 1),
        bestStrategy: { ...wf.best, activeSignalNow: 'long', oosTrades: 8, baselinePWin: 0.65, embargoSatisfied: true },
        allStrategies: wf.all,
        macro: evaluateMacroEnvironment(nowMs),
        evidenceSnippets: [],
        historicalCalibration: ledger.getCalibrationSummary(nowMs),
        nowUtc: createdNowIso
      });
      const fpB = buildVerifiedFactPack({
        indicators: computeIndicators('MSFT', 'EQUITY', 'bars-file', seedBars, nowMs, 1, 1),
        bestStrategy: { ...wf.best, activeSignalNow: 'long', oosTrades: 8, baselinePWin: 0.65, embargoSatisfied: true },
        allStrategies: wf.all,
        macro: evaluateMacroEnvironment(nowMs),
        evidenceSnippets: [],
        historicalCalibration: ledger.getCalibrationSummary(nowMs),
        nowUtc: createdNowIso
      });
      const baseProp = {
        mode: 'offline' as const,
        model: 'deterministic-offline-v1',
        decision: 'long' as const,
        thesis: 'Trend continuation breakout.',
        edge: 'Walk-forward edge.',
        otherSide: 'Profit taking.',
        invalidation: 'Close below stop.',
        entry: seedLastClose,
        stop: seedLastClose * 0.96,
        target: seedLastClose * 1.08,
        pWin: 0.65,
        paidRisks: [] as string[],
        unpaidRisks: [] as string[],
        inputTokens: 0,
        outputTokens: 0,
        estimatedCostUsd: 0
      };
      for (const [id, sym, fp] of [
        ['v19-open-aapl', 'AAPL', fpA],
        ['v19-open-msft', 'MSFT', fpB]
      ] as const) {
        ledger.recordVerdict({
          id,
          createdUtc: createdNowIso,
          symbol: sym,
          verdict: 'GO',
          decision: 'long',
          entry: seedLastClose,
          stop: seedLastClose * 0.96,
          target1: seedLastClose * 1.08,
          target2: seedLastClose * 1.12,
          pWinRaw: 0.65,
          pWinCalibrated: 0.6,
          expectedValueR: 0.8,
          sizing: null,
          laws: [],
          allUnpaidRisks: [],
          proposal: baseProp,
          factpack: fp,
          pineScript: '//pine',
          markdownReport: '# report'
        });
      }
    } finally {
      ledger.close();
    }

    const scoreBareErr: string[] = [];
    const scoreBareCode = await runCli(['score', '--resolve', '--bars-file', bareArrayPath, '--db', multiOpenDb, '--json'], {
      stdout: () => {},
      stderr: (s) => scoreBareErr.push(s)
    });
    assert.equal(scoreBareCode, 1);
    assert.match(scoreBareErr.join('\n'), /symbol map object.*not a bare array/i);
    const checkAfterBare = new QuantLedger({ dbPath: multiOpenDb, readOnly: true });
    try {
      const s = checkAfterBare.getCalibrationSummary(nowMs);
      assert.equal(s.resolvedCount, 0);
      assert.equal(s.expiredCount, 0);
      assert.equal(s.totalVerdicts, 2);
    } finally {
      checkAfterBare.close();
    }

    // 2. CLI --bars-file rejects invalid calendar dates (2026-02-31) and wraps invalid JSON cleanly
    const badDateBars = [...seedBars, { date: '2026-02-31', open: 100, high: 105, low: 95, close: 102, volume: 1_000_000 }];
    const badDatePath = join(dir, 'bad-date-bars.json');
    const badJsonPath = join(dir, 'bad-json-bars.json');
    writeFileSync(badDatePath, JSON.stringify(badDateBars), 'utf8');
    writeFileSync(badJsonPath, 'not valid json {', 'utf8');

    const badDateStderr: string[] = [];
    assert.equal(
      await runCli(['analyze', 'AAPL', '--bars-file', badDatePath, '--json'], {
        stdout: () => {},
        stderr: (s) => badDateStderr.push(s)
      }),
      1
    );
    assert.match(badDateStderr.join('\n'), /2026-02-31/);

    const badJsonStderr: string[] = [];
    assert.equal(
      await runCli(['analyze', 'AAPL', '--bars-file', badJsonPath, '--json'], {
        stdout: () => {},
        stderr: (s) => badJsonStderr.push(s)
      }),
      1
    );
    assert.match(badJsonStderr.join('\n'), /Flag --bars-file.*is not valid JSON/i);

    // 3. Online LLM is strictly opt-in (unset SLIMQUANT_ALLOW_ONLINE_LLM blocks generateProposal & scanWatchlist)
    const prevAllow = process.env.SLIMQUANT_ALLOW_ONLINE_LLM;
    delete process.env.SLIMQUANT_ALLOW_ONLINE_LLM;
    try {
      assert.equal(isOnlineLlmDisabled(), true);
      const wfOff = runPurgedWalkForward(seedBars, undefined, 'EQUITY');
      const fpOff = buildVerifiedFactPack({
        indicators: computeIndicators('AAPL', 'EQUITY', 'bars-file', seedBars, nowMs, 1, 1),
        bestStrategy: wfOff.best,
        allStrategies: wfOff.all,
        macro: evaluateMacroEnvironment(nowMs),
        evidenceSnippets: [],
        historicalCalibration: new QuantLedger({ dbPath: ':memory:' }).getCalibrationSummary(nowMs),
        nowUtc: createdNowIso
      });
      await assert.rejects(
        () => generateProposal(fpOff, { provider: 'gemini', apiKey: 'AIzaSyDummyKey1234567890123456789012345' }),
        /disabled by default.*SLIMQUANT_ALLOW_ONLINE_LLM=1/i
      );
      await assert.rejects(
        () => scanWatchlist({ symbols: ['AAPL'], provider: 'openai', barsMapOverride: { AAPL: seedBars }, persist: false }),
        /disabled by default.*SLIMQUANT_ALLOW_ONLINE_LLM=1/i
      );
    } finally {
      if (prevAllow === undefined) delete process.env.SLIMQUANT_ALLOW_ONLINE_LLM;
      else process.env.SLIMQUANT_ALLOW_ONLINE_LLM = prevAllow;
    }

    // 4. MCP ledger_score surfaces fetchErrors + isError=true when missing symbol in bars map, and resolves when bars map covers it
    const mcpDataDir = join(dir, 'mcp-data');
    mkdirSync(mcpDataDir, { recursive: true });
    // Copy multiOpenDb into mcpDataDir/ledger.sqlite by writing directly to mcpDataDir/ledger.sqlite
    const mcpDbPath = join(mcpDataDir, 'ledger.sqlite');
    const mcpLedger = new QuantLedger({ dbPath: mcpDbPath });
    try {
      const wfM = runPurgedWalkForward(seedBars, undefined, 'EQUITY');
      const fpM = buildVerifiedFactPack({
        indicators: computeIndicators('AAPL', 'EQUITY', 'bars-file', seedBars, nowMs, 1, 1),
        bestStrategy: wfM.best,
        allStrategies: wfM.all,
        macro: evaluateMacroEnvironment(nowMs),
        evidenceSnippets: [],
        historicalCalibration: mcpLedger.getCalibrationSummary(nowMs),
        nowUtc: createdNowIso
      });
      const propM = {
        mode: 'offline' as const,
        model: 'deterministic-offline-v1',
        decision: 'long' as const,
        thesis: 'Setup.',
        edge: 'Edge.',
        otherSide: 'Flow.',
        invalidation: 'Stop.',
        entry: seedLastClose,
        stop: seedLastClose * 0.96,
        target: seedLastClose * 1.08,
        pWin: 0.65,
        paidRisks: [] as string[],
        unpaidRisks: [] as string[],
        inputTokens: 0,
        outputTokens: 0,
        estimatedCostUsd: 0
      };
      for (const [id, sym] of [
        ['v19-mcp-aapl', 'AAPL'],
        ['v19-mcp-msft', 'MSFT']
      ] as const) {
        mcpLedger.recordVerdict({
          id,
          createdUtc: createdNowIso,
          symbol: sym,
          verdict: 'GO',
          decision: 'long',
          entry: seedLastClose,
          stop: seedLastClose * 0.96,
          target1: seedLastClose * 1.08,
          target2: seedLastClose * 1.12,
          pWinRaw: 0.65,
          pWinCalibrated: 0.6,
          expectedValueR: 0.8,
          sizing: null,
          laws: [],
          allUnpaidRisks: [],
          proposal: propM,
          factpack: fpM,
          pineScript: '//pine',
          markdownReport: '# report'
        });
      }
    } finally {
      mcpLedger.close();
    }

    const mcpTransport = new StdioClientTransport({
      command: process.execPath,
      args: [resolve('dist/src/cli.js'), 'serve'],
      env: { ...process.env, SLIMQUANT_DATA_DIR: mcpDataDir, SLIMQUANT_ALLOW_ONLINE_LLM: '0' }
    });
    const mcpClient = new Client({ name: 'v19-mcp-test', version: '1.0.0' }, { capabilities: {} });
    try {
      await mcpClient.connect(mcpTransport);
      // Partial bars map: AAPL resolves, MSFT records fetchErrors & triggers isError=true
      const partialRes = await mcpClient.callTool({
        name: 'ledger_score',
        arguments: { resolveOpen: true, bars: { AAPL: resolveBars } }
      });
      assert.equal(Boolean(partialRes.isError), true);
      const partialText =
        partialRes.content && Array.isArray(partialRes.content) && partialRes.content[0] && 'text' in partialRes.content[0]
          ? String(partialRes.content[0].text)
          : '';
      const partialObj = JSON.parse(partialText) as {
        ok?: boolean;
        resolvedNow?: number;
        fetchErrors?: Array<{ symbol: string; error: string }>;
      };
      assert.equal(partialObj.ok, false);
      assert.equal(partialObj.resolvedNow, 1);
      assert.equal(partialObj.fetchErrors?.length, 1);
      assert.equal(partialObj.fetchErrors?.[0]?.symbol, 'MSFT');

      // Complete bars map: MSFT resolves cleanly with ok=true & isError=false
      const fullRes = await mcpClient.callTool({
        name: 'ledger_score',
        arguments: { resolveOpen: true, bars: { AAPL: resolveBars, MSFT: resolveBars } }
      });
      assert.equal(Boolean(fullRes.isError), false);
      const fullText =
        fullRes.content && Array.isArray(fullRes.content) && fullRes.content[0] && 'text' in fullRes.content[0]
          ? String(fullRes.content[0].text)
          : '';
      const fullObj = JSON.parse(fullText) as {
        ok?: boolean;
        resolvedNow?: number;
        fetchErrors?: unknown[];
      };
      assert.equal(fullObj.ok, true);
      assert.equal(fullObj.resolvedNow, 1);
      assert.equal(fullObj.fetchErrors?.length, 0);

      // scan_watchlist offline via bars map
      const scanBarsRes = await mcpClient.callTool({
        name: 'scan_watchlist',
        arguments: { symbols: ['AAPL'], provider: 'offline', persist: false, bars: { AAPL: seedBars } }
      });
      assert.equal(Boolean(scanBarsRes.isError), false);
      const scanBarsText =
        scanBarsRes.content && Array.isArray(scanBarsRes.content) && scanBarsRes.content[0] && 'text' in scanBarsRes.content[0]
          ? String(scanBarsRes.content[0].text)
          : '';
      const scanBarsObj = JSON.parse(scanBarsText) as { results?: Array<{ symbol: string }>; errors?: unknown[] };
      assert.equal(scanBarsObj.results?.length, 1);
      assert.equal(scanBarsObj.errors?.length, 0);
    } finally {
      await mcpClient.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 6, retryDelay: 50 });
  }
});
