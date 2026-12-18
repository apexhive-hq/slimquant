import { existsSync } from 'node:fs';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { formatOnlineLlmDisabledError, isOnlineLlmDisabled } from './adversarial.js';
import { analyzeAsset, auditProposal, scanWatchlist } from './engine.js';
import { assertContainedDbPath, getSafeDataDir, QuantLedger } from './ledger.js';
import { redactSecretsString } from './redactor.js';
import type { OhlcvBar } from './types.js';
import { SLIMQUANT_VERSION } from './version.js';

export interface McpServerOptions {
  /** Fixed ledger DB filename or contained path inside SLIMQUANT_DATA_DIR / ~/.slimquant. */
  dbPath?: string;
  dataDir?: string;
}

const MODEL_ID_REGEX = /^[a-zA-Z0-9._:-]+$/;

function checkOnlineProviderAllowed(provider: 'offline' | 'gemini' | 'openai' | 'anthropic'): void {
  if (provider !== 'offline' && isOnlineLlmDisabled()) {
    throw new Error(formatOnlineLlmDisabledError());
  }
}

export function createConcurrencyGate(limit: number, maxQueued = 64) {
  if (!Number.isInteger(limit) || limit < 1) {
    throw new Error(`Invalid concurrency limit (${limit}): must be an integer >= 1.`);
  }
  if (!Number.isInteger(maxQueued) || maxQueued < 0) {
    throw new Error(`Invalid maxQueued (${maxQueued}): must be an integer >= 0.`);
  }
  let active = 0;
  const queue: Array<() => void> = [];
  return async <T>(task: () => Promise<T>): Promise<T> => {
    if (active >= limit) {
      if (queue.length >= maxQueued) {
        throw new Error('Server busy: concurrent request queue full; retry shortly.');
      }
      await new Promise<void>((resolveWait) => queue.push(resolveWait));
    } else {
      active += 1;
    }
    try {
      return await task();
    } finally {
      const next = queue.shift();
      if (next) {
        // Transfer slot directly to FIFO waiter so synchronous callers cannot barge in
        next();
      } else {
        active -= 1;
      }
    }
  };
}

function isValidCalendarDate(dateStr: string): boolean {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(dateStr);
  if (!m) return false;
  const y = Number(m[1]);
  const mo = Number(m[2]);
  const d = Number(m[3]);
  const dt = new Date(Date.UTC(y, mo - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() + 1 === mo && dt.getUTCDate() === d;
}

function safeJsonText(value: unknown): string {
  return redactSecretsString(JSON.stringify(value, null, 2));
}

function wrapMcpHandler<TArgs>(
  handler: (args: TArgs) => Promise<{ content: Array<{ type: 'text'; text: string }> }>
): (args: TArgs) => Promise<{ content: Array<{ type: 'text'; text: string }>; isError?: boolean }> {
  return async (args: TArgs) => {
    try {
      return await handler(args);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return {
        isError: true,
        content: [{ type: 'text', text: redactSecretsString(msg) }]
      };
    }
  };
}

const BarSchema = z
  .object({
    date: z
      .string()
      .regex(/^\d{4}-\d{2}-\d{2}$/, 'Date must be YYYY-MM-DD')
      .refine(isValidCalendarDate, 'Invalid calendar YYYY-MM-DD date'),
    open: z.number().finite().positive(),
    high: z.number().finite().positive(),
    low: z.number().finite().positive(),
    close: z.number().finite().positive(),
    volume: z.number().finite().nonnegative()
  })
  .refine((b) => b.high >= Math.max(b.open, b.close, b.low) && b.low <= Math.min(b.open, b.close, b.high), {
    message: 'Invalid OHLCV bar geometry (high/low must bound open/close)'
  });

function formatCompactVerdict(verdict: Awaited<ReturnType<typeof analyzeAsset>>) {
  return {
    id: verdict.id,
    symbol: verdict.symbol,
    pointValue: verdict.factpack.indicators.pointValue,
    verdict: verdict.verdict,
    decision: verdict.decision,
    entry: verdict.entry,
    stop: verdict.stop,
    target1: verdict.target1,
    target2: verdict.target2,
    pWinCalibrated: verdict.pWinCalibrated,
    expectedValueR: verdict.expectedValueR,
    sizing: verdict.sizing,
    compactEstimatedTokens: verdict.factpack.compactEstimatedTokens,
    factpackSha256: verdict.factpack.factpackSha256,
    bestStrategy: verdict.factpack.bestStrategy,
    laws: verdict.laws,
    proposal: {
      mode: verdict.proposal.mode,
      model: verdict.proposal.model,
      thesis: verdict.proposal.thesis,
      edge: verdict.proposal.edge,
      otherSide: verdict.proposal.otherSide,
      invalidation: verdict.proposal.invalidation,
      inputTokens: verdict.proposal.inputTokens,
      outputTokens: verdict.proposal.outputTokens
    }
  };
}

/**
 * Creates the native stdio slimquant MCP server with 5 tools:
 * analyze_asset, audit_proposal, scan_watchlist, export_pine, and ledger_score.
 * Ledger storage is strictly locked inside the configured safe data directory (never caller-chosen paths).
 */
export function createSlimQuantMcpServer(options: McpServerOptions = {}): McpServer {
  const dataDir = options.dataDir ?? getSafeDataDir();
  const lockedDbPath = assertContainedDbPath(options.dbPath ?? 'ledger.sqlite', dataDir);

  const server = new McpServer({
    name: 'slimquant',
    version: SLIMQUANT_VERSION
  });
  const runBoundedNetworkOp = createConcurrencyGate(2);

  server.tool(
    'analyze_asset',
    'Run indicators, purged walk-forward backtest, macro schedule, contract pointValue sizing, and 20 risk laws.',
    {
      symbol: z.string().trim().min(1).max(32).describe('Ticker or pair, e.g. AAPL, BTCUSDT, ES, XAUUSD'),
      provider: z.enum(['offline', 'gemini', 'openai', 'anthropic']).default('offline'),
      model: z.string().max(80).regex(MODEL_ID_REGEX).optional(),
      capitalUsd: z.number().positive().max(1_000_000_000).default(100_000),
      days: z.number().int().min(90).max(1000).default(400),
      persist: z.boolean().default(false),
      bars: z.array(BarSchema).min(90).max(1000).optional()
    },
    wrapMcpHandler(async (args) => {
      checkOnlineProviderAllowed(args.provider);
      if (args.bars && args.persist) {
        throw new Error('Cannot persist verdicts computed from caller-supplied bars; omit bars or set persist=false.');
      }
      const runExec = () =>
        analyzeAsset({
          symbol: args.symbol,
          provider: args.provider,
          model: args.model,
          days: args.days,
          mandate: { capitalUsd: args.capitalUsd },
          dbPath: lockedDbPath,
          persist: args.persist,
          barsOverride: args.bars,
          sourceOverride: args.bars ? 'caller-bars' : undefined
        });
      const verdict = !args.bars || args.provider !== 'offline' ? await runBoundedNetworkOp(runExec) : await runExec();

      return {
        content: [{ type: 'text', text: safeJsonText(formatCompactVerdict(verdict)) }]
      };
    })
  );

  server.tool(
    'audit_proposal',
    'Audit an external AI agent or trader proposal (entry/stop/target/pWin/thesis) against real market data and all 20 deterministic risk laws.',
    {
      symbol: z.string().trim().min(1).max(32),
      decision: z.enum(['long', 'short', 'no trade']),
      entry: z.number().finite().positive().nullable(),
      stop: z.number().finite().positive().nullable(),
      target: z.number().finite().positive().nullable(),
      pWin: z.number().finite().min(0).max(1).nullable().optional(),
      thesis: z.string().min(1).max(600),
      edge: z.string().min(1).max(600),
      otherSide: z.string().min(1).max(600),
      invalidation: z.string().min(1).max(600),
      paidRisks: z.array(z.string().max(240)).max(8).optional(),
      unpaidRisks: z.array(z.string().max(240)).max(8).optional(),
      sourceAgent: z.string().max(80).optional(),
      capitalUsd: z.number().positive().max(1_000_000_000).default(100_000),
      days: z.number().int().min(90).max(1000).default(400),
      persist: z.boolean().default(false),
      bars: z.array(BarSchema).min(90).max(1000).optional()
    },
    wrapMcpHandler(async (args) => {
      if (args.bars && args.persist) {
        throw new Error('Cannot persist external proposals audited against caller-supplied bars; omit bars or set persist=false.');
      }
      const runExec = () =>
        auditProposal({
          symbol: args.symbol,
          decision: args.decision,
          entry: args.entry,
          stop: args.stop,
          target: args.target,
          pWin: args.pWin ?? null,
          thesis: args.thesis,
          edge: args.edge,
          otherSide: args.otherSide,
          invalidation: args.invalidation,
          paidRisks: args.paidRisks,
          unpaidRisks: args.unpaidRisks,
          sourceAgent: args.sourceAgent,
          days: args.days,
          mandate: { capitalUsd: args.capitalUsd },
          dbPath: lockedDbPath,
          persist: args.persist,
          barsOverride: args.bars,
          sourceOverride: args.bars ? 'caller-bars' : undefined
        });
      const verdict = !args.bars ? await runBoundedNetworkOp(runExec) : await runExec();

      return {
        content: [{ type: 'text', text: safeJsonText(formatCompactVerdict(verdict)) }]
      };
    })
  );

  server.tool(
    'scan_watchlist',
    'Screen multiple tickers with 0-token walk-forward pre-gating before optional single-pass LLM analysis.',
    {
      symbols: z.array(z.string().trim().min(1).max(32)).min(1).max(25),
      provider: z.enum(['offline', 'gemini', 'openai', 'anthropic']).default('offline'),
      model: z.string().max(80).regex(MODEL_ID_REGEX).optional(),
      capitalUsd: z.number().positive().max(1_000_000_000).default(100_000),
      days: z.number().int().min(90).max(1000).default(400),
      persist: z.boolean().default(false),
      bars: z.record(z.string().trim().min(1).max(32), z.array(BarSchema).min(90).max(1000)).optional()
    },
    wrapMcpHandler(async (args) => {
      checkOnlineProviderAllowed(args.provider);
      if (args.bars && args.persist) {
        throw new Error('Cannot persist scan results computed from caller-supplied bars; omit bars or set persist=false.');
      }
      const runScan = () =>
        scanWatchlist({
          symbols: args.symbols,
          provider: args.provider,
          model: args.model,
          mandate: { capitalUsd: args.capitalUsd },
          days: args.days,
          dbPath: lockedDbPath,
          persist: args.persist,
          barsMapOverride: args.bars,
          sourceOverride: args.bars ? 'caller-bars' : undefined,
          timeoutMs: 120_000
        });
      const out = !args.bars || args.provider !== 'offline' ? await runBoundedNetworkOp(runScan) : await runScan();

      const summary = {
        scanned: out.scanned,
        preGatedSkipped: out.preGatedSkipped,
        totalInputTokens: out.totalInputTokens,
        totalOutputTokens: out.totalOutputTokens,
        totalEstimatedCostUsd: out.totalEstimatedCostUsd,
        errors: out.errors,
        results: out.results.map((r) => ({
          symbol: r.symbol,
          pointValue: r.factpack.indicators.pointValue,
          verdict: r.verdict,
          decision: r.decision,
          entry: r.entry,
          stop: r.stop,
          target1: r.target1,
          target2: r.target2,
          pWinCalibrated: r.pWinCalibrated,
          expectedValueR: r.expectedValueR,
          quantity: r.sizing?.quantity ?? 0,
          bestStrategy: r.factpack.bestStrategy.strategy,
          oosSharpe: r.factpack.bestStrategy.oosSharpe
        }))
      };

      return {
        content: [{ type: 'text', text: safeJsonText(summary) }]
      };
    })
  );

  server.tool(
    'export_pine',
    'Analyze an asset and return a ready-to-paste TradingView Pine Script v6 indicator overlay.',
    {
      symbol: z.string().trim().min(1).max(32),
      capitalUsd: z.number().positive().max(1_000_000_000).default(100_000),
      days: z.number().int().min(90).max(1000).default(400),
      bars: z.array(BarSchema).min(90).max(1000).optional()
    },
    wrapMcpHandler(async (args) => {
      const runExec = () =>
        analyzeAsset({
          symbol: args.symbol,
          provider: 'offline',
          days: args.days,
          mandate: { capitalUsd: args.capitalUsd },
          dbPath: lockedDbPath,
          persist: false,
          barsOverride: args.bars,
          sourceOverride: args.bars ? 'caller-bars' : undefined
        });
      const verdict = !args.bars ? await runBoundedNetworkOp(runExec) : await runExec();

      return {
        content: [
          {
            type: 'text',
            text: redactSecretsString(verdict.pineScript)
          }
        ]
      };
    })
  );

  server.tool(
    'ledger_score',
    'Inspect tamper-evident hash-chain calibration metrics and optionally resolve open paper verdicts.',
    {
      resolveOpen: z.boolean().default(false),
      limit: z.number().int().min(1).max(100).default(20),
      bars: z.record(z.string().trim().min(1).max(32), z.array(BarSchema).min(1).max(1000)).optional()
    },
    wrapMcpHandler(async (args) => {
      const barsMapUpper: Record<string, OhlcvBar[]> | undefined = args.bars
        ? Object.fromEntries(Object.entries(args.bars).map(([k, v]) => [k.trim().toUpperCase(), v]))
        : undefined;
      const customFetcher = barsMapUpper
        ? async (sym: string): Promise<OhlcvBar[]> => {
            const found = barsMapUpper[sym.trim().toUpperCase()];
            if (!found || found.length === 0) {
              throw new Error(`No bars in caller-supplied map for symbol "${sym}".`);
            }
            return found;
          }
        : undefined;

      const executeScore = async () => {
        const dbMissingReadOnly = !args.resolveOpen && !existsSync(lockedDbPath);
        const ledger = new QuantLedger(
          dbMissingReadOnly
            ? { dbPath: ':memory:' }
            : { dbPath: lockedDbPath, readOnly: !args.resolveOpen }
        );
        try {
          let resolvedNow = 0;
          let expiredNow = 0;
          let fetchErrors: Array<{ symbol: string; error: string }> = [];
          let summary;
          if (args.resolveOpen) {
            const r = await ledger.resolveOpenVerdicts(customFetcher, undefined, { deadlineMs: Date.now() + 120_000 });
            resolvedNow = r.resolvedNow;
            expiredNow = r.expiredNow;
            fetchErrors = r.fetchErrors;
            summary = r.summary;
          } else {
            summary = ledger.getCalibrationSummary();
          }
          const chainCheck = summary.ledgerChainValid
            ? { valid: true, entries: summary.ledgerEntries, headSha256: summary.ledgerHeadSha256 }
            : ledger.verifyLedgerChain();
          const recentVerdicts = ledger.listVerdicts(args.limit);
          const ok = chainCheck.valid && fetchErrors.length === 0;

          return {
            ok,
            resolvedNow,
            expiredNow,
            fetchErrors,
            chainCheck,
            summary,
            recentVerdicts
          };
        } finally {
          ledger.close();
        }
      };

      const scorePayload =
        args.resolveOpen && !customFetcher ? await runBoundedNetworkOp(executeScore) : await executeScore();
      return {
        isError: !scorePayload.ok,
        content: [
          {
            type: 'text',
            text: safeJsonText(scorePayload)
          }
        ]
      };
    })
  );

  return server;
}

/** Starts the stdio MCP server transport until stdin closes. */
export async function runMcpStdioServer(options: McpServerOptions = {}): Promise<void> {
  const server = createSlimQuantMcpServer(options);
  const transport = new StdioServerTransport();
  let closed = false;
  let resolveDone!: () => void;
  const done = new Promise<void>((r) => {
    resolveDone = r;
  });
  const shutdown = () => {
    if (closed) return;
    closed = true;
    process.off('SIGINT', shutdown);
    process.off('SIGTERM', shutdown);
    process.stdin.off('end', shutdown);
    process.stdin.off('close', shutdown);
    void Promise.resolve(server.close()).catch(() => {}).finally(resolveDone);
  };
  process.stdin.once('end', shutdown);
  process.stdin.once('close', shutdown);
  process.once('SIGINT', shutdown);
  process.once('SIGTERM', shutdown);
  try {
    await server.connect(transport);
    server.server.onclose = shutdown;
  } catch (err) {
    shutdown();
    throw err;
  }
  await done;
}
