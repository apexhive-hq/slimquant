#!/usr/bin/env node
import { randomUUID } from 'node:crypto';
import { closeSync, existsSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, isAbsolute, join, parse, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import { analyzeAsset, auditProposal, runBenchmarkSuite, scanWatchlist } from './engine.js';
import { checkKillSwitchActive, DEFAULT_MANDATE } from './laws.js';
import { getSafeDataDir, QuantLedger } from './ledger.js';
import { formatDisplayPrice, isValidOhlcvBarStrict, normalizeAndDedupeBars } from './market-data.js';
import { runMcpStdioServer } from './mcp-server.js';
import { redactSecretsString } from './redactor.js';
import type { LlmProvider, OhlcvBar } from './types.js';
import { SLIMQUANT_VERSION } from './version.js';

export interface CliIo {
  stdout: (line: string) => void;
  stderr: (line: string) => void;
}

const DEFAULT_IO: CliIo = {
  stdout: (line) => process.stdout.write(`${line}\n`),
  stderr: (line) => process.stderr.write(`${line}\n`)
};

function printHelp(io: CliIo): void {
  io.stdout(
    [
      `slimquant v${SLIMQUANT_VERSION} — deterministic quant risk gate, purged walk-forward backtest, and compact brief CLI`,
      '',
      'Usage:',
      '  slimquant analyze <symbol> [options]',
      '  slimquant audit <symbol> (--file <proposal.json> | --decision <long|short> --entry <n> --stop <n> --target <n> ...)',
      '  slimquant scan <sym1,sym2,...> [options]',
      '  slimquant score [--resolve] [--repair-mirror] [--bars-file <file.json>] [--db <path>] [--out <file>] [--json]',
      '  slimquant pine <symbol> [--bars-file <file.json>] [--capital <usd>] [--days <n>] [--db <path>] [--out <file>]',
      '  slimquant serve [--db <filename>]',
      '  slimquant doctor [--db <path>] [--out <file>] [--json]',
      '  slimquant benchmark [--out <file>] [--json]',
      '',
      'Options:',
      '  --provider <offline|gemini|openai|anthropic>   Default: offline (analyze/scan)',
      '  --offline                                      Force 0-token offline mode (analyze/scan/audit)',
      '  --model <id>                                   Override LLM model id (analyze/scan)',
      '  --bars-file <file.json>                        Load local OHLCV JSON bars offline (analyze/audit/scan/score/pine)',
      '  --capital <usd>                                Account equity USD (default: 100000)',
      '  --days <n>                                     Lookback daily bars (90-1000, default: 400)',
      '  --db <path>                                    SQLite ledger path (or :memory:)',
      '  --persist                                      Record verdicts to ledger (CLI defaults to read-only)',
      '  --no-persist                                   Explicitly disable ledger persistence (default)',
      '  --pine                                         Print Pine Script v6 output alongside report',
      '  --out <file>                                   Write primary output to file',
      '  --json                                         Emit machine-readable JSON output (all except pine/serve)',
      '  --file <proposal.json>                         Proposal JSON input for audit subcommand',
      '  --decision/--entry/--stop/--target/--pwin      Inline audit proposal levels',
      '  --thesis/--edge/--other-side/--invalidation    Inline audit rationale fields',
      '  --paid-risks/--unpaid-risks/--source-agent     Inline audit risk lists and agent label',
      '  --resolve / --repair-mirror                    Score subcommand ledger maintenance flags',
      '  -v, --version                                  Print version',
      '  -h, --help                                     Show help'
    ].join('\n')
  );
}

interface ParsedArgs {
  positional: string[];
  flags: Record<string, string | boolean>;
}

const BOOLEAN_FLAGS = new Set(['help', 'version', 'json', 'offline', 'persist', 'no-persist', 'pine', 'resolve', 'repair-mirror']);
const VALUE_FLAGS = new Set([
  'provider',
  'model',
  'bars-file',
  'capital',
  'days',
  'db',
  'out',
  'decision',
  'entry',
  'stop',
  'target',
  'pwin',
  'thesis',
  'edge',
  'other-side',
  'invalidation',
  'file',
  'source-agent',
  'paid-risks',
  'unpaid-risks'
]);

const ALLOWED_FLAGS_BY_CMD: Record<string, ReadonlySet<string>> = {
  analyze: new Set(['provider', 'offline', 'model', 'bars-file', 'capital', 'days', 'db', 'persist', 'no-persist', 'pine', 'out', 'json']),
  audit: new Set([
    'file',
    'offline',
    'bars-file',
    'decision',
    'entry',
    'stop',
    'target',
    'pwin',
    'thesis',
    'edge',
    'other-side',
    'invalidation',
    'paid-risks',
    'unpaid-risks',
    'source-agent',
    'capital',
    'days',
    'db',
    'persist',
    'no-persist',
    'pine',
    'out',
    'json'
  ]),
  scan: new Set(['provider', 'offline', 'model', 'bars-file', 'capital', 'days', 'db', 'persist', 'no-persist', 'out', 'json']),
  score: new Set(['resolve', 'repair-mirror', 'bars-file', 'db', 'out', 'json']),
  pine: new Set(['bars-file', 'capital', 'days', 'db', 'out']),
  serve: new Set(['db']),
  doctor: new Set(['db', 'out', 'json']),
  benchmark: new Set(['out', 'json'])
};

function validateCommandFlagsAndPositionals(cmd: string, positional: readonly string[], flags: Record<string, string | boolean>): void {
  const allowed = ALLOWED_FLAGS_BY_CMD[cmd];
  if (!allowed) return;
  for (const key of Object.keys(flags)) {
    if (!allowed.has(key)) {
      throw new Error(`Unsupported option "--${key}" for command "${cmd}". Run "slimquant --help" for usage.`);
    }
  }
  if (cmd === 'serve' || cmd === 'doctor' || cmd === 'benchmark' || cmd === 'score') {
    if (positional.length > 1) {
      throw new Error(`Unexpected positional argument "${positional[1]}" for command "${cmd}".`);
    }
  } else if (cmd === 'analyze' || cmd === 'pine') {
    if (positional.length > 2) {
      throw new Error(`Unexpected positional argument "${positional[2]}" for command "${cmd}".`);
    }
  } else if (cmd === 'audit') {
    if (positional.length > 2) {
      throw new Error(`Unexpected positional argument "${positional[2]}" for command "audit".`);
    }
  }
}

function isKnownOptionToken(token: string): boolean {
  if (token === '-h' || token === '--help' || token === '-v' || token === '--version') return true;
  if (!token.startsWith('--')) return false;
  const rawName = token.slice(2);
  const eq = rawName.indexOf('=');
  const k = eq > 0 ? rawName.slice(0, eq) : rawName;
  return BOOLEAN_FLAGS.has(k) || VALUE_FLAGS.has(k);
}

function parseArgv(argv: readonly string[]): ParsedArgs {
  const positional: string[] = [];
  const flags: Record<string, string | boolean> = {};

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i]!;
    if (token === '-h' || token === '--help') {
      flags.help = true;
      continue;
    }
    if (token === '-v' || token === '--version') {
      flags.version = true;
      continue;
    }
    if (token.startsWith('--')) {
      const eq = token.indexOf('=');
      if (eq > 2) {
        const k = token.slice(2, eq);
        const v = token.slice(eq + 1);
        if (!BOOLEAN_FLAGS.has(k) && !VALUE_FLAGS.has(k)) {
          throw new Error(`Unknown option "--${k}". Run "slimquant --help" for valid flags.`);
        }
        if (BOOLEAN_FLAGS.has(k)) {
          throw new Error(`Flag "--${k}" does not accept a value.`);
        }
        if (!v.trim()) {
          throw new Error(`Option "--${k}" requires a non-empty value.`);
        }
        flags[k] = v;
        continue;
      }

      const k = token.slice(2);
      if (!BOOLEAN_FLAGS.has(k) && !VALUE_FLAGS.has(k)) {
        throw new Error(`Unknown option "--${k}". Run "slimquant --help" for valid flags.`);
      }
      if (VALUE_FLAGS.has(k)) {
        const next = argv[i + 1];
        if (next === undefined || next.startsWith('--') || isKnownOptionToken(next)) {
          throw new Error(`Option "--${k}" requires a value.`);
        }
        if (!next.trim()) {
          throw new Error(`Option "--${k}" requires a non-empty value.`);
        }
        flags[k] = next;
        i += 1;
      } else {
        flags[k] = true;
      }
      continue;
    }
    if (token.startsWith('-')) {
      throw new Error(`Unknown option "${token}". Run "slimquant --help" for valid flags.`);
    }
    positional.push(token);
  }
  return { positional, flags };
}

function parseProvider(raw: string | boolean | undefined): Exclude<LlmProvider, 'external'> {
  if (!raw || raw === true) return 'offline';
  if (raw === 'offline' || raw === 'gemini' || raw === 'openai' || raw === 'anthropic') {
    return raw;
  }
  throw new Error(`Unsupported provider "${String(raw)}". Expected offline, gemini, openai, or anthropic.`);
}

function parsePositiveNumber(raw: string | boolean | undefined, fallback: number, name: string): number {
  if (raw === undefined || raw === false) return fallback;
  if (raw === true) throw new Error(`Flag --${name} requires a numeric value.`);
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) throw new Error(`Flag --${name} must be a positive number.`);
  return n;
}

function parseBoundedInt(
  raw: string | boolean | undefined,
  fallback: number,
  name: string,
  min: number,
  max: number
): number {
  if (raw === undefined || raw === false) return fallback;
  if (raw === true || !raw.trim()) throw new Error(`Flag --${name} requires an integer value.`);
  const n = Number(raw);
  if (!Number.isInteger(n) || n < min || n > max) {
    throw new Error(`Flag --${name} must be an integer between ${min} and ${max}.`);
  }
  return n;
}

function isWithinPrefix(absPath: string, prefix: string): boolean {
  const normA = process.platform === 'win32' ? absPath.toLowerCase() : absPath;
  const normP = process.platform === 'win32' ? prefix.toLowerCase() : prefix;
  if (normA === normP) return true;
  const withSep = normP.endsWith(sep) ? normP : `${normP}${sep}`;
  return normA.startsWith(withSep);
}

function writeOutFile(outPath: string, content: string): void {
  let anchor: string;
  let targetAbs: string;
  if (!isAbsolute(outPath)) {
    anchor = realpathSync(process.cwd());
    targetAbs = resolve(anchor, outPath);
  } else {
    const abs = resolve(outPath);
    const candidates = [
      resolve(process.cwd()),
      resolve(tmpdir()),
      ...(process.platform !== 'win32' ? ['/tmp', '/var'] : [])
    ];
    let matchedAnchor: string | null = null;
    let matchedTarget: string | null = null;
    for (const p of candidates) {
      if (isWithinPrefix(abs, p) && existsSync(p)) {
        const realPrefix = realpathSync(p);
        const relTail = abs.slice(p.length).replace(/^[/\\]+/, '');
        matchedAnchor = realPrefix;
        matchedTarget = relTail ? join(realPrefix, relTail) : realPrefix;
        break;
      }
    }
    anchor = matchedAnchor ?? parse(abs).root;
    targetAbs = matchedTarget ?? abs;
  }

  const root = parse(targetAbs).root;
  const walkBase = isWithinPrefix(targetAbs, anchor) ? anchor : root;
  const relSegments = targetAbs
    .slice(walkBase.length)
    .replace(/^[/\\]+/, '')
    .split(/[/\\]+/)
    .filter(Boolean);
  if (relSegments.length === 0) {
    throw new Error(`Invalid output file path: ${outPath}`);
  }
  const fileName = relSegments.pop()!;
  let cur = walkBase;
  for (const seg of relSegments) {
    cur = join(cur, seg);
    let created = false;
    try {
      const st = lstatSync(cur);
      if (st.isSymbolicLink()) {
        throw new Error(`Security error: refusing to write output through symlink (${outPath}).`);
      }
      if (!st.isDirectory()) {
        throw new Error(`Output path ancestor is not a directory (${cur}).`);
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
        try {
          mkdirSync(cur, { mode: 0o700 });
          created = true;
        } catch (mkErr) {
          if ((mkErr as NodeJS.ErrnoException)?.code === 'EEXIST') {
            const stAfter = lstatSync(cur);
            if (stAfter.isSymbolicLink()) {
              throw new Error(`Security error: refusing to write output through symlink (${outPath}).`);
            }
            if (!stAfter.isDirectory()) {
              throw new Error(`Output path ancestor is not a directory (${cur}).`);
            }
          } else {
            throw mkErr;
          }
        }
      } else {
        throw err;
      }
    }
    if (!created && lstatSync(cur).isSymbolicLink()) {
      throw new Error(`Security error: refusing to write output through symlink (${outPath}).`);
    }
  }
  const realParent = realpathSync(cur);
  const finalPath = join(realParent, fileName || basename(targetAbs));
  try {
    if (lstatSync(targetAbs).isSymbolicLink()) {
      throw new Error(`Security error: refusing to write output through symlink (${outPath}).`);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') throw err;
  }
  try {
    if (lstatSync(finalPath).isSymbolicLink()) {
      throw new Error(`Security error: refusing to write output through symlink (${outPath}).`);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') throw err;
  }
  const tmpOut = join(realParent, `.${process.pid}.${randomUUID().slice(0, 8)}.tmp`);
  try {
    const fd = openSync(tmpOut, 'wx', 0o600);
    try {
      writeFileSync(fd, content, 'utf8');
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(tmpOut, finalPath);
  } catch (err) {
    try {
      rmSync(tmpOut, { force: true });
    } catch {
      // Ignore temp cleanup
    }
    throw err;
  }
}

function parseDbOption(raw: string | boolean | undefined): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim();
  return trimmed ? trimmed : undefined;
}

function readBarsFile(rawPath: string | boolean | undefined, symbol?: string): {
  barsOverride?: OhlcvBar[];
  barsMapOverride?: Record<string, OhlcvBar[]>;
  sourceOverride?: string;
} {
  if (typeof rawPath !== 'string' || !rawPath.trim()) {
    return {};
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(resolve(rawPath.trim()), 'utf8'));
  } catch (err) {
    const code = err && typeof err === 'object' && 'code' in err ? String((err as { code?: unknown }).code) : '';
    if (code === 'ENOENT' || code === 'EISDIR') throw err;
    throw new Error(
      `Flag --bars-file (${rawPath}) is not valid JSON: ${err instanceof Error ? err.message : String(err)}`
    );
  }
  const validateBarsArray = (items: unknown[], contextLabel: string): OhlcvBar[] => {
    for (let i = 0; i < items.length; i += 1) {
      const row = items[i] as OhlcvBar;
      if (!isValidOhlcvBarStrict(row)) {
        const badDate = row && typeof row === 'object' && 'date' in row ? String((row as { date?: unknown }).date) : 'invalid';
        throw new Error(
          `Flag --bars-file (${contextLabel}) contains invalid OHLCV bar at index ${i} (date="${badDate}").`
        );
      }
    }
    const cleaned = normalizeAndDedupeBars(items as OhlcvBar[]);
    if (cleaned.length === 0) {
      throw new Error(`Flag --bars-file (${contextLabel}) contains no valid OHLCV bars.`);
    }
    return cleaned;
  };
  if (Array.isArray(parsed)) {
    const cleaned = validateBarsArray(parsed, rawPath);
    if (symbol) {
      return {
        barsOverride: cleaned,
        barsMapOverride: { [symbol.trim().toUpperCase()]: cleaned },
        sourceOverride: 'bars-file'
      };
    }
    return { barsOverride: cleaned, sourceOverride: 'bars-file' };
  }
  if (parsed && typeof parsed === 'object') {
    const outMap: Record<string, OhlcvBar[]> = {};
    for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
      if (!Array.isArray(v)) {
        throw new Error(`Flag --bars-file object entry "${k}" must be an OHLCV array.`);
      }
      outMap[k.trim().toUpperCase()] = validateBarsArray(v, `${rawPath}:${k}`);
    }
    if (symbol) {
      const target = outMap[symbol.trim().toUpperCase()];
      if (!target || target.length === 0) {
        throw new Error(`Flag --bars-file does not contain valid OHLCV bars for symbol "${symbol}".`);
      }
      return { barsOverride: target, barsMapOverride: outMap, sourceOverride: 'bars-file' };
    }
    return { barsMapOverride: outMap, sourceOverride: 'bars-file' };
  }
  throw new Error(`Flag --bars-file (${rawPath}) must be a JSON array of OHLCV bars or a symbol map object.`);
}

/** Executes the CLI command and returns process exit code (0 on success, non-zero on error). */
export async function runCli(argv: readonly string[], io: CliIo = DEFAULT_IO): Promise<number> {
  try {
    const { positional, flags } = parseArgv(argv);

    if (flags.version) {
      io.stdout(SLIMQUANT_VERSION);
      return 0;
    }
    if (flags.help || positional.length === 0) {
      printHelp(io);
      return 0;
    }

    const cmd = positional[0]!.toLowerCase();
    validateCommandFlagsAndPositionals(cmd, positional, flags);

    if (cmd === 'serve') {
      const dbOpt = parseDbOption(flags.db);
      await runMcpStdioServer({ dbPath: dbOpt });
      return 0;
    }

    if (cmd === 'doctor') {
      const nodeMajor = Number(process.versions.node.split('.')[0] ?? '0');
      const nodeMinor = Number(process.versions.node.split('.')[1] ?? '0');
      const nodeOk = nodeMajor > 22 || (nodeMajor === 22 && nodeMinor >= 13);

      const defaultHomeDb = join(getSafeDataDir(), 'ledger.sqlite');
      const rawExplicitDb = typeof flags.db === 'string' ? flags.db.trim() : null;
      const explicitDb = rawExplicitDb ? (rawExplicitDb === ':memory:' ? ':memory:' : resolve(rawExplicitDb)) : null;
      let targetDbPath = ':memory:';
      let ledgerPresent = false;

      if (explicitDb) {
        if (explicitDb !== ':memory:') {
          ledgerPresent = existsSync(explicitDb);
          targetDbPath = ledgerPresent ? explicitDb : ':memory:';
        }
      } else if (existsSync(defaultHomeDb)) {
        ledgerPresent = true;
        targetDbPath = defaultHomeDb;
      }

      let sqliteOk = true;
      let chain: { valid: boolean; error?: string } = { valid: true };
      let ledger: QuantLedger | null = null;
      try {
        ledger = new QuantLedger({
          dbPath: targetDbPath,
          readOnly: ledgerPresent && targetDbPath !== ':memory:'
        });
        chain = ledger.verifyLedgerChain();
      } catch (dbErr) {
        sqliteOk = false;
        chain = {
          valid: false,
          error: redactSecretsString(dbErr instanceof Error ? dbErr.message : String(dbErr))
        };
      } finally {
        try {
          ledger?.close();
        } catch {
          // Ignore close error on damaged DB
        }
      }

      const checkedLabel = explicitDb ?? defaultHomeDb;
      const activeKill = checkKillSwitchActive(DEFAULT_MANDATE.killSwitchPath);
      const report = {
        ok: nodeOk && sqliteOk && chain.valid,
        version: SLIMQUANT_VERSION,
        nodeVersion: process.versions.node,
        nodeRequirementMet: nodeOk,
        sqliteOk,
        ledgerPresent,
        checkedDbPath: checkedLabel,
        ledgerChainValid: chain.valid,
        ledgerChainError: chain.error ?? null,
        killSwitchPresent: activeKill !== null,
        killSwitchPath: activeKill,
        providersConfigured: {
          gemini: Boolean(process.env.GEMINI_API_KEY?.trim()),
          openai: Boolean(process.env.OPENAI_API_KEY?.trim()),
          anthropic: Boolean(process.env.ANTHROPIC_API_KEY?.trim())
        }
      };

      const outText = redactSecretsString(
        flags.json
          ? JSON.stringify(report, null, 2)
          : [
              `slimquant doctor (v${report.version})`,
              `Node.js: ${report.nodeVersion} (requirement >=22.13.0: ${report.nodeRequirementMet ? 'OK' : 'FAIL'})`,
              `SQLite + Hash Chain (${checkedLabel}${ledgerPresent ? '' : ', not created yet'}): ${report.ledgerChainValid ? 'OK' : `FAIL (${report.ledgerChainError})`}`,
              `Kill Switch: ${report.killSwitchPresent ? `ACTIVE (${report.killSwitchPath})` : 'clear'}`,
              `Optional LLM Keys: gemini=${report.providersConfigured.gemini}, openai=${report.providersConfigured.openai}, anthropic=${report.providersConfigured.anthropic}`
            ].join('\n')
      );

      if (typeof flags.out === 'string') {
        writeOutFile(flags.out, outText);
      }
      io.stdout(outText);
      return report.ok ? 0 : 1;
    }

    if (cmd === 'benchmark') {
      const bench = await runBenchmarkSuite();
      const lines = [
        `slimquant benchmark (passed=${bench.passed}, elapsedMs=${bench.elapsedMs}, chainValid=${bench.ledgerChainValid})`,
        '',
        '| Symbol | Verdict | Decision | OOS Trades | Embargo | Compact Bytes | Est. Tokens | Corpus Est. Tokens | LLM Tokens |',
        '| --- | --- | --- | --- | --- | --- | --- | --- | --- |',
        ...bench.assets.map(
          (a) =>
            `| ${a.symbol} | ${a.verdict} | ${a.decision} | ${a.oosTrades} | ${a.embargoBars} | ${a.compactBytes} | ${a.compactEstimatedTokens} | ${a.rawCorpusEstimatedTokens} | ${a.llmTokens} |`
        )
      ];
      const outText = redactSecretsString(flags.json ? JSON.stringify(bench, null, 2) : lines.join('\n'));
      if (typeof flags.out === 'string') {
        writeOutFile(flags.out, outText);
      }
      io.stdout(outText);
      return bench.passed ? 0 : 1;
    }

    if (cmd === 'analyze') {
      const symbol = positional[1]?.trim();
      if (!symbol) {
        throw new Error('Usage: slimquant analyze <symbol> [options]');
      }
      const provider = flags.offline ? 'offline' : parseProvider(flags.provider);
      const capitalUsd = parsePositiveNumber(flags.capital, DEFAULT_MANDATE.capitalUsd, 'capital');
      const days = parseBoundedInt(flags.days, 400, 'days', 90, 1000);
      const persist = flags.persist === true && flags['no-persist'] !== true;
      const dbPath = parseDbOption(flags.db);
      const model = typeof flags.model === 'string' ? flags.model : undefined;
      const loadedBars = readBarsFile(flags['bars-file'], symbol);

      const verdict = await analyzeAsset({
        symbol,
        provider,
        model,
        days,
        barsOverride: loadedBars.barsOverride,
        sourceOverride: loadedBars.sourceOverride,
        mandate: { capitalUsd },
        dbPath,
        persist
      });

      if (flags.json) {
        const payload = redactSecretsString(JSON.stringify(verdict, null, 2));
        if (typeof flags.out === 'string') writeOutFile(flags.out, payload);
        io.stdout(payload);
      } else {
        const chunks = [verdict.markdownReport];
        if (flags.pine) {
          chunks.push('```pine', verdict.pineScript.trimEnd(), '```', '');
        }
        const outText = redactSecretsString(chunks.join('\n'));
        if (typeof flags.out === 'string') writeOutFile(flags.out, outText);
        io.stdout(outText);
      }
      return 0;
    }

    if (cmd === 'audit') {
      const symbolArg = positional[1];
      const capitalUsd = parsePositiveNumber(flags.capital, DEFAULT_MANDATE.capitalUsd, 'capital');
      const days = parseBoundedInt(flags.days, 400, 'days', 90, 1000);
      const persist = flags.persist === true && flags['no-persist'] !== true;
      const dbPath = parseDbOption(flags.db);

      let filePayload: Record<string, unknown> = {};
      if (typeof flags.file === 'string') {
        const parsedRaw: unknown = JSON.parse(readFileSync(resolve(flags.file), 'utf8'));
        if (!parsedRaw || typeof parsedRaw !== 'object' || Array.isArray(parsedRaw)) {
          throw new Error('Proposal file JSON root must be a plain object.');
        }
        filePayload = parsedRaw as Record<string, unknown>;
      }

      const symbol = (symbolArg ?? (typeof filePayload.symbol === 'string' ? filePayload.symbol : '')).trim();
      const decisionRawRaw =
        typeof flags.decision === 'string'
          ? flags.decision
          : typeof filePayload.decision === 'string'
            ? filePayload.decision
            : '';
      const decisionRaw = decisionRawRaw.trim().toLowerCase() as 'long' | 'short' | 'no trade' | '';
      if (!symbol || (decisionRaw !== 'long' && decisionRaw !== 'short' && decisionRaw !== 'no trade')) {
        throw new Error('Usage: slimquant audit <symbol> (--file <json> | --decision <long|short> --entry <n> --stop <n> --target <n> --thesis <txt> --edge <txt> --other-side <txt> --invalidation <txt>)');
      }

      const optFiniteNumber = (
        flagVal: string | boolean | undefined,
        fileKey: string,
        name: string,
        opts: { positiveOnly?: boolean; min?: number; max?: number } = {}
      ): number | null => {
        if (typeof flagVal === 'string') {
          if (!flagVal.trim()) {
            throw new Error(`Option "--${name}" must be a finite number (received blank string).`);
          }
          const parsed = Number(flagVal);
          if (!Number.isFinite(parsed)) {
            throw new Error(`Option "--${name}" must be a finite number (received "${flagVal}").`);
          }
          if (opts.positiveOnly && parsed <= 0) {
            throw new Error(`Option "--${name}" must be > 0.`);
          }
          if (opts.min !== undefined && parsed < opts.min) {
            throw new Error(`Option "--${name}" must be >= ${opts.min}.`);
          }
          if (opts.max !== undefined && parsed > opts.max) {
            throw new Error(`Option "--${name}" must be <= ${opts.max}.`);
          }
          return parsed;
        }
        const fv = filePayload[fileKey];
        if (fv === undefined || fv === null) return null;
        if (typeof fv !== 'number' || !Number.isFinite(fv)) {
          throw new Error(`Proposal file field "${fileKey}" must be a finite number or null.`);
        }
        if (opts.positiveOnly && fv <= 0) {
          throw new Error(`Proposal file field "${fileKey}" must be > 0.`);
        }
        if (opts.min !== undefined && fv < opts.min) {
          throw new Error(`Proposal file field "${fileKey}" must be >= ${opts.min}.`);
        }
        if (opts.max !== undefined && fv > opts.max) {
          throw new Error(`Proposal file field "${fileKey}" must be <= ${opts.max}.`);
        }
        return fv;
      };
      const strOrFile = (flagVal: string | boolean | undefined, fileKey: string, fallback = ''): string => {
        if (typeof flagVal === 'string') return flagVal;
        const fv = filePayload[fileKey];
        if (fv === undefined || fv === null) return fallback;
        if (typeof fv !== 'string') {
          throw new Error(`Proposal file field "${fileKey}" must be a string.`);
        }
        return fv;
      };
      const arrOrFile = (flagVal: string | boolean | undefined, fileKey: string, flagName = fileKey): string[] => {
        if (typeof flagVal === 'string') {
          const trimmed = flagVal.trim();
          if (trimmed.startsWith('[')) {
            const parsed = JSON.parse(trimmed) as unknown;
            if (!Array.isArray(parsed) || parsed.some((x) => typeof x !== 'string')) {
              throw new Error(`Flag "--${flagName}" JSON must be a string array.`);
            }
            return parsed;
          }
          return trimmed ? trimmed.split(';').map((s) => s.trim()).filter(Boolean) : [];
        }
        const fv = filePayload[fileKey];
        if (fv === undefined || fv === null) return [];
        if (!Array.isArray(fv) || fv.some((x) => typeof x !== 'string')) {
          throw new Error(`Proposal file field "${fileKey}" must be an array of strings.`);
        }
        return fv;
      };

      const loadedBars = readBarsFile(flags['bars-file'], symbol);
      const verdict = await auditProposal({
        symbol,
        decision: decisionRaw,
        entry: optFiniteNumber(flags.entry, 'entry', 'entry', { positiveOnly: true }),
        stop: optFiniteNumber(flags.stop, 'stop', 'stop', { positiveOnly: true }),
        target: optFiniteNumber(flags.target, 'target', 'target', { positiveOnly: true }),
        pWin: optFiniteNumber(flags.pwin, 'pWin', 'pwin', { min: 0, max: 1 }),
        thesis: strOrFile(flags.thesis, 'thesis'),
        edge: strOrFile(flags.edge, 'edge'),
        otherSide: strOrFile(flags['other-side'], 'otherSide'),
        invalidation: strOrFile(flags.invalidation, 'invalidation'),
        paidRisks: arrOrFile(flags['paid-risks'], 'paidRisks', 'paid-risks'),
        unpaidRisks: arrOrFile(flags['unpaid-risks'], 'unpaidRisks', 'unpaid-risks'),
        sourceAgent: strOrFile(flags['source-agent'], 'sourceAgent', 'cli-external'),
        days,
        barsOverride: loadedBars.barsOverride,
        sourceOverride: loadedBars.sourceOverride,
        mandate: { capitalUsd },
        dbPath,
        persist
      });

      if (flags.json) {
        const payload = redactSecretsString(JSON.stringify(verdict, null, 2));
        if (typeof flags.out === 'string') writeOutFile(flags.out, payload);
        io.stdout(payload);
      } else {
        const chunks = [verdict.markdownReport];
        if (flags.pine) {
          chunks.push('```pine', verdict.pineScript.trimEnd(), '```', '');
        }
        const outText = redactSecretsString(chunks.join('\n'));
        if (typeof flags.out === 'string') writeOutFile(flags.out, outText);
        io.stdout(outText);
      }
      return 0;
    }

    if (cmd === 'scan') {
      const rawList = positional.slice(1).join(',');
      const symbols = rawList
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      if (symbols.length === 0) {
        throw new Error('Usage: slimquant scan <sym1,sym2,...> [options]');
      }
      const provider = flags.offline ? 'offline' : parseProvider(flags.provider);
      const model = typeof flags.model === 'string' ? flags.model : undefined;
      const capitalUsd = parsePositiveNumber(flags.capital, DEFAULT_MANDATE.capitalUsd, 'capital');
      const days = parseBoundedInt(flags.days, 400, 'days', 90, 1000);
      const persist = flags.persist === true && flags['no-persist'] !== true;
      const dbPath = parseDbOption(flags.db);
      const loadedBars = readBarsFile(flags['bars-file'], symbols.length === 1 ? symbols[0] : undefined);
      if (flags['bars-file'] && symbols.length > 1 && !loadedBars.barsMapOverride) {
        throw new Error(
          'Flag --bars-file for multi-symbol scan must be a JSON symbol map object (e.g. {"AAPL": [...]}), not a bare array.'
        );
      }

      const scan = await scanWatchlist({
        symbols,
        provider,
        model,
        days,
        barsMapOverride: loadedBars.barsMapOverride,
        sourceOverride: loadedBars.sourceOverride,
        mandate: { capitalUsd },
        dbPath,
        persist
      });

      if (flags.json) {
        const payload = redactSecretsString(JSON.stringify(scan, null, 2));
        if (typeof flags.out === 'string') writeOutFile(flags.out, payload);
        io.stdout(payload);
      } else {
        const lines = [
          `slimquant scan (${scan.scanned} symbols, ${scan.results.length} analyzed, ${scan.errors.length} error(s), preGatedSkipped=${scan.preGatedSkipped}, LLM tokens=${scan.totalInputTokens + scan.totalOutputTokens})`,
          '',
          '| Symbol | Verdict | Direction | Entry | Stop | Target1 | pWin | EV(R) | Strategy |',
          '| --- | --- | --- | --- | --- | --- | --- | --- | --- |',
          ...scan.results.map(
            (r) =>
              `| ${redactSecretsString(r.symbol)} | ${r.verdict} | ${r.decision} | ${formatDisplayPrice(r.entry)} | ${formatDisplayPrice(r.stop)} | ${formatDisplayPrice(r.target1)} | ${r.pWinCalibrated !== null ? `${(r.pWinCalibrated * 100).toFixed(1)}%` : 'n/a'} | ${r.expectedValueR ?? 'n/a'} | ${r.factpack.bestStrategy.strategy} |`
          )
        ];
        if (scan.errors.length > 0) {
          lines.push('', 'Errors:', ...scan.errors.map((e) => `- ${redactSecretsString(e.symbol)}: ${e.error}`));
        }
        const text = redactSecretsString(lines.join('\n'));
        if (typeof flags.out === 'string') writeOutFile(flags.out, text);
        io.stdout(text);
      }
      return scan.results.length === 0 && scan.errors.length > 0 ? 1 : 0;
    }

    if (cmd === 'score') {
      const rawExplicitDb = typeof flags.db === 'string' ? flags.db.trim() : null;
      const explicitDb = rawExplicitDb ? (rawExplicitDb === ':memory:' ? ':memory:' : resolve(rawExplicitDb)) : null;
      const defaultDb = join(getSafeDataDir(), 'ledger.sqlite');
      const targetDb = explicitDb ?? defaultDb;
      const mutating = Boolean(flags.resolve || flags['repair-mirror']);
      const missingReadOnly = targetDb === ':memory:' || (!mutating && !existsSync(targetDb));
      const ledger = new QuantLedger(
        missingReadOnly
          ? { dbPath: ':memory:' }
          : { dbPath: targetDb, readOnly: !mutating }
      );
      try {
        let resolvedNow = 0;
        let expiredNow = 0;
        let repairedMirrorEntries = 0;
        let fetchErrors: Array<{ symbol: string; error: string }> = [];
        if (flags['repair-mirror']) {
          repairedMirrorEntries = ledger.repairJsonlFromSqlite();
        }
        let summary;
        if (flags.resolve) {
          const loadedBars = readBarsFile(flags['bars-file']);
          if (flags['bars-file'] && !loadedBars.barsMapOverride) {
            throw new Error(
              'Flag --bars-file for "score --resolve" must be a JSON symbol map object (e.g. {"AAPL": [...]}), not a bare array.'
            );
          }
          const customFetcher = flags['bars-file']
            ? async (sym: string): Promise<OhlcvBar[]> => {
                const upper = sym.trim().toUpperCase();
                if (loadedBars.barsMapOverride) {
                  const found = loadedBars.barsMapOverride[upper];
                  if (!found || found.length === 0) {
                    throw new Error(`No bars in --bars-file for symbol "${sym}".`);
                  }
                  return found;
                }
                throw new Error(`No bars in --bars-file for symbol "${sym}".`);
              }
            : undefined;
          const out = await ledger.resolveOpenVerdicts(customFetcher);
          resolvedNow = out.resolvedNow;
          expiredNow = out.expiredNow;
          fetchErrors = out.fetchErrors;
          summary = out.summary;
        } else {
          if (flags['bars-file']) {
            throw new Error('Flag --bars-file on "score" requires "--resolve".');
          }
          summary = ledger.getCalibrationSummary();
        }
        const chainCheck = summary.ledgerChainValid
          ? { valid: true, entries: summary.ledgerEntries, headSha256: summary.ledgerHeadSha256 }
          : ledger.verifyLedgerChain();
        const recent = ledger.listVerdicts(20);
        const payload = { resolvedNow, expiredNow, repairedMirrorEntries, fetchErrors, chainCheck, summary, recent };

        const textLines = [
          `slimquant ledger score (resolvedNow=${resolvedNow}, expiredNow=${expiredNow})`,
          `Verdicts: ${summary.totalVerdicts} total, ${summary.resolvedCount} resolved (${summary.wins}W / ${summary.losses}L), ${summary.expiredCount} expired`,
          `Brier Score: ${summary.brierScore ?? 'n/a'} | Bias: ${summary.calibrationBias} | Shrinkage: ${summary.shrinkageFactor}`,
          `Consecutive Losses: ${summary.consecutiveLosses} | Today Loss (R): ${summary.todayRealizedLossR} | Hash Chain: ${chainCheck.valid ? 'VALID' : `BROKEN (${chainCheck.error ?? 'mismatch'})`}`
        ];
        if (fetchErrors.length > 0) {
          textLines.push('Fetch Errors:', ...fetchErrors.map((e) => `- ${e.symbol}: ${e.error}`));
        }
        const outText = redactSecretsString(flags.json ? JSON.stringify(payload, null, 2) : textLines.join('\n'));

        if (typeof flags.out === 'string') {
          writeOutFile(flags.out, outText);
        }
        io.stdout(outText);
        if (!flags.json && fetchErrors.length > 0) {
          for (const e of fetchErrors) {
            io.stderr(`slimquant warning: failed to fetch bars for ${redactSecretsString(e.symbol)}: ${redactSecretsString(e.error)}`);
          }
        }
        return chainCheck.valid && fetchErrors.length === 0 ? 0 : 1;
      } finally {
        ledger.close();
      }
    }

    if (cmd === 'pine') {
      const symbol = positional[1]?.trim();
      if (!symbol) {
        throw new Error('Usage: slimquant pine <symbol> [options]');
      }
      const capitalUsd = parsePositiveNumber(flags.capital, DEFAULT_MANDATE.capitalUsd, 'capital');
      const days = parseBoundedInt(flags.days, 400, 'days', 90, 1000);
      const dbPath = parseDbOption(flags.db);
      const loadedBars = readBarsFile(flags['bars-file'], symbol);
      const verdict = await analyzeAsset({
        symbol,
        provider: 'offline',
        days,
        barsOverride: loadedBars.barsOverride,
        sourceOverride: loadedBars.sourceOverride,
        mandate: { capitalUsd },
        dbPath,
        persist: false
      });
      const pineOut = redactSecretsString(verdict.pineScript);
      if (typeof flags.out === 'string') {
        writeOutFile(flags.out, pineOut);
      }
      io.stdout(pineOut);
      return 0;
    }

    throw new Error(`Unknown command "${cmd}". Run "slimquant --help" for usage.`);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    io.stderr(`slimquant error: ${redactSecretsString(msg)}`);
    return 1;
  }
}

function isExecutedAsEntrypoint(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return pathToFileURL(realpathSync(entry)).href === import.meta.url;
  } catch {
    return false;
  }
}

if (isExecutedAsEntrypoint()) {
  runCli(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
