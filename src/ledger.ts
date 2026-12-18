import { createHash, randomUUID } from 'node:crypto';
import {
  chmodSync,
  closeSync,
  constants as fsConstants,
  existsSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  renameSync,
  rmSync,
  writeFileSync
} from 'node:fs';
import { homedir, hostname } from 'node:os';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { canonicalJsonStringify } from './evidence.js';
import { isUsEasternDstActive } from './macro.js';
import { fetchDailyBars, inferAssetClass, normalizeAndDedupeBars } from './market-data.js';
import { redactSecretsDeep } from './redactor.js';
import type {
  CalibrationSummary,
  FinalVerdict,
  OhlcvBar,
  TradeDirection,
  VerdictDecision
} from './types.js';

export interface QuantLedgerOptions {
  dbPath?: string;
  jsonlPath?: string | null;
  readOnly?: boolean;
}

export interface StoredVerdictRow {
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
  factpackSha256: string;
  status: 'OPEN' | 'RESOLVED' | 'EXPIRED' | 'SKIPPED';
  outcome: number | null;
  realizedR: number | null;
  resolvedUtc: string | null;
  resolvedReason: string | null;
}

export interface ChainVerificationResult {
  valid: boolean;
  entries: number;
  headSha256: string;
  brokenSeq?: number;
  error?: string;
}

const GENESIS_HASH = '0'.repeat(64);
const MAX_OPEN_DAYS_BEFORE_EXPIRY = 30;
const MAX_FILLED_DAYS_BEFORE_EXPIRY = 60;

function sha256Hex(input: string): string {
  return createHash('sha256').update(input, 'utf8').digest('hex');
}

function round4(n: number): number {
  return Math.round(n * 10_000) / 10_000;
}

const LOCK_SLEEP_BUF = new Int32Array(new SharedArrayBuffer(4));

function sleepSyncMs(ms: number): void {
  Atomics.wait(LOCK_SLEEP_BUF, 0, 0, Math.max(1, ms));
}

function bestEffortRmWithRetry(pathStr: string): void {
  for (let attempt = 0; attempt < 3; attempt += 1) {
    try {
      rmSync(pathStr, { force: true });
      return;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if ((code === 'EPERM' || code === 'EBUSY' || code === 'EACCES') && attempt < 2) {
        sleepSyncMs(15);
        continue;
      }
      throw err;
    }
  }
}

function assertNotSymlinkPath(pathStr: string): void {
  try {
    if (lstatSync(pathStr).isSymbolicLink()) {
      throw new Error(`Security error: target ledger path cannot be a symlink (${pathStr}).`);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') throw err;
  }
}

function sameNullableNum(a: number | null | undefined, b: number | null | undefined): boolean {
  if (a === null || a === undefined) return b === null || b === undefined;
  if (b === null || b === undefined) return false;
  return Math.abs(a - b) <= 1e-9;
}

function resolvePathFollowingSymlinks(rawPath: string, depth = 0, visited = new Set<string>()): string {
  const abs = resolve(rawPath);
  if (depth > 40) {
    throw new Error('Security error: symlink resolution exceeded maximum depth.');
  }
  const trailing: string[] = [];
  let cur = abs;
  while (true) {
    try {
      const real = realpathSync(cur);
      return trailing.length > 0 ? join(real, ...trailing.reverse()) : real;
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === 'ELOOP') {
        throw new Error(`Security error: circular symlink detected at ${cur}.`);
      }
      try {
        const st = lstatSync(cur);
        if (st.isSymbolicLink()) {
          if (visited.has(cur)) {
            throw new Error(`Security error: circular symlink detected at ${cur}.`);
          }
          visited.add(cur);
          let physicalParent: string;
          try {
            physicalParent = realpathSync(dirname(cur));
          } catch {
            physicalParent = resolvePathFollowingSymlinks(dirname(cur), depth + 1, visited);
          }
          const target = resolve(physicalParent, readlinkSync(cur));
          const resolvedTarget = resolvePathFollowingSymlinks(target, depth + 1, visited);
          return trailing.length > 0 ? join(resolvedTarget, ...trailing.reverse()) : resolvedTarget;
        }
      } catch (innerErr) {
        if (innerErr instanceof Error && innerErr.message.startsWith('Security error:')) {
          throw innerErr;
        }
      }
      const parent = dirname(cur);
      if (parent === cur) return abs;
      trailing.push(basename(cur));
      cur = parent;
    }
  }
}

function bestEffortChmod(targetPath: string, mode: number): void {
  try {
    chmodSync(targetPath, mode);
  } catch {
    // Ignore on filesystems/OSes without POSIX mode bits (e.g., Windows)
  }
}

function bestEffortFsyncDir(dirPath: string): void {
  try {
    const fd = openSync(dirPath, 'r');
    try {
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
  } catch {
    // Ignore on platforms where directory descriptors cannot be opened/fsynced (e.g., Windows)
  }
}

function sameNullableStr(a: string | null | undefined, b: string | null | undefined): boolean {
  return (a ?? null) === (b ?? null);
}

function isProcessDead(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return false;
  } catch (err) {
    return (err as NodeJS.ErrnoException)?.code === 'ESRCH';
  }
}

const LOCAL_HOST_NS = (() => {
  let raw = hostname();
  try {
    raw += `|${readlinkSync('/proc/self/ns/pid')}`;
  } catch {
    // Non-Linux or /proc unavailable
  }
  return createHash('sha256').update(raw).digest('hex').slice(0, 12);
})();

function parseLockToken(tok: string): { sameHost: boolean; pid: number } {
  const parts = tok.split(':');
  if (parts.length >= 3) {
    return { sameHost: parts[0] === LOCAL_HOST_NS, pid: Number(parts[1]) };
  }
  if (parts.length === 2) {
    return { sameHost: true, pid: Number(parts[0]) };
  }
  return { sameHost: false, pid: Number.NaN };
}

function finiteOrNull(v: number | null | undefined): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? v : null;
}

function getAssetBarCloseStamp(symbol: string, barDate: string): { epochMs: number; iso: string } {
  let isCrypto = false;
  try {
    isCrypto = inferAssetClass(symbol).assetClass.startsWith('CRYPTO');
  } catch {
    isCrypto = symbol.trim().toUpperCase().endsWith('USDT') || symbol.trim().toUpperCase().endsWith('-USD') || symbol.trim().toUpperCase().endsWith('-PERP');
  }
  if (isCrypto) {
    const iso = `${barDate}T23:59:59Z`;
    return { epochMs: Date.parse(iso), iso };
  }
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(barDate);
  if (m) {
    const closeHourUtc = isUsEasternDstActive(Number(m[1]), Number(m[2]), Number(m[3]), 16, 0) ? 20 : 21;
    const iso = `${barDate}T${closeHourUtc}:00:00Z`;
    return { epochMs: Date.parse(iso), iso };
  }
  const iso = `${barDate}T21:00:00Z`;
  return { epochMs: Date.parse(iso), iso };
}

/** Returns the default ledger root directory used by sandboxed MCP handlers. */
export function getSafeDataDir(): string {
  const custom = process.env.SLIMQUANT_DATA_DIR?.trim();
  return custom ? resolve(custom) : join(homedir(), '.slimquant');
}

/** Validates that a ledger database path (including symlinks) stays inside allowedDir (or equals ':memory:'). */
export function assertContainedDbPath(rawDbPath: string, allowedDir = getSafeDataDir()): string {
  if (rawDbPath === ':memory:') return ':memory:';
  const base = resolve(allowedDir);
  const target = resolve(base, rawDbPath);
  const realBase = resolvePathFollowingSymlinks(base);
  const realTarget = resolvePathFollowingSymlinks(target);
  const rel = relative(realBase, realTarget);
  if (!rel || rel.startsWith('..') || isAbsolute(rel)) {
    throw new Error(`Security error: ledger path escapes allowed data directory (${realBase}).`);
  }
  return realTarget;
}

/**
 * Persistent audit ledger backed by node:sqlite and an append-only SHA-256 hash-chained log.
 * Uses cross-process file locking around SQLite COMMIT + synced JSONL append to prevent dual-write races.
 */
export class QuantLedger {
  private readonly db: DatabaseSync;
  private readonly dbPath: string;
  private readonly jsonlPath: string | null;
  private readonly lockPaths: string[];
  private readonly readOnly: boolean;

  constructor(options: QuantLedgerOptions = {}) {
    this.readOnly = options.readOnly ?? false;
    const rawDbPath = options.dbPath ?? join(getSafeDataDir(), 'ledger.sqlite');
    const canonicalDbPath = rawDbPath === ':memory:' ? ':memory:' : resolvePathFollowingSymlinks(rawDbPath);
    this.dbPath = canonicalDbPath;

    if (!this.readOnly && canonicalDbPath !== ':memory:') {
      mkdirSync(dirname(canonicalDbPath), { recursive: true, mode: 0o700 });
      bestEffortChmod(dirname(canonicalDbPath), 0o700);
    }

    this.db =
      this.readOnly && canonicalDbPath !== ':memory:'
        ? new DatabaseSync(canonicalDbPath, { readOnly: true })
        : new DatabaseSync(canonicalDbPath);
    try {
      this.db.exec('PRAGMA busy_timeout = 5000;');
      if (!this.readOnly) {
        this.db.exec('PRAGMA journal_mode = DELETE;');
      }

      let rawJsonlPath: string | null;
      if (options.jsonlPath !== undefined) {
        rawJsonlPath = options.jsonlPath;
      } else if (canonicalDbPath === ':memory:') {
        rawJsonlPath = null;
      } else if (basename(canonicalDbPath) === 'ledger.sqlite') {
        rawJsonlPath = resolve(dirname(canonicalDbPath), 'verdicts_ledger.jsonl');
      } else {
        rawJsonlPath = `${canonicalDbPath}.jsonl`;
      }
      if (options.jsonlPath === undefined && rawJsonlPath) {
        assertNotSymlinkPath(rawJsonlPath);
      }
      this.jsonlPath = rawJsonlPath ? resolvePathFollowingSymlinks(rawJsonlPath) : null;
      if (options.jsonlPath === undefined && canonicalDbPath !== ':memory:' && this.jsonlPath) {
        const dirRel = relative(dirname(canonicalDbPath), dirname(this.jsonlPath));
        if (this.jsonlPath === canonicalDbPath || dirRel.startsWith('..') || isAbsolute(dirRel)) {
          throw new Error('Security error: JSONL mirror symlink escapes ledger directory.');
        }
      }

      if (!this.readOnly && this.jsonlPath) {
        mkdirSync(dirname(this.jsonlPath), { recursive: true, mode: 0o700 });
        bestEffortChmod(dirname(this.jsonlPath), 0o700);
      }

      const locks = new Set<string>();
      if (canonicalDbPath !== ':memory:') locks.add(`${canonicalDbPath}.lock`);
      if (this.jsonlPath) locks.add(`${this.jsonlPath}.lock`);
      this.lockPaths = Array.from(locks).sort();

      if (!this.readOnly || canonicalDbPath === ':memory:') {
        this.initSchema();
        if (!this.readOnly && canonicalDbPath !== ':memory:') {
          bestEffortChmod(canonicalDbPath, 0o600);
        }
      }
    } catch (initErr) {
      try {
        this.db.close();
      } catch {
        // Ignore close cleanup failure
      }
      throw initErr;
    }
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS verdicts (
        id TEXT PRIMARY KEY,
        created_utc TEXT NOT NULL,
        symbol TEXT NOT NULL,
        verdict TEXT NOT NULL,
        decision TEXT NOT NULL,
        entry REAL,
        stop REAL,
        target1 REAL,
        target2 REAL,
        p_win_raw REAL,
        p_win_calibrated REAL,
        expected_value_r REAL,
        risk_pct REAL,
        factpack_sha256 TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'OPEN',
        outcome REAL,
        realized_r REAL,
        resolved_utc TEXT,
        resolved_reason TEXT,
        payload_json TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_verdicts_status ON verdicts(status, symbol);
      CREATE INDEX IF NOT EXISTS idx_verdicts_created ON verdicts(created_utc);

      CREATE TABLE IF NOT EXISTS ledger_chain (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        prev_hash TEXT NOT NULL,
        event_type TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        entry_sha256 TEXT NOT NULL,
        created_utc TEXT NOT NULL
      );
    `);
    try {
      this.db.exec('ALTER TABLE verdicts ADD COLUMN risk_pct REAL');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (!/duplicate column name/i.test(msg)) {
        throw err;
      }
    }
  }

  private acquireSingleLock(lockPath: string): { path: string; token: string } {
    const token = `${LOCAL_HOST_NS}:${process.pid}:${randomUUID()}`;
    const deadline = Date.now() + 5000;
    let delayMs = 5;
    while (true) {
      try {
        const fd = openSync(lockPath, 'wx', 0o600);
        try {
          writeFileSync(fd, `${token}\n`, 'utf8');
        } catch (writeErr) {
          try {
            closeSync(fd);
          } catch {
            // Ignore close failure
          }
          try {
            rmSync(lockPath, { force: true });
          } catch {
            // Ignore orphan lock cleanup failure
          }
          throw writeErr;
        }
        closeSync(fd);
        bestEffortChmod(lockPath, 0o600);
        return { path: lockPath, token };
      } catch (err) {
        const code = (err as NodeJS.ErrnoException)?.code;
        if (this.readOnly && (code === 'EPERM' || code === 'EACCES' || code === 'EROFS')) {
          throw err;
        }
        if ((code === 'EPERM' || code === 'EACCES' || code === 'EBUSY') && Date.now() < deadline) {
          sleepSyncMs(delayMs);
          delayMs = Math.min(50, delayMs * 2);
          continue;
        }
        if (code !== 'EEXIST') throw err;
        if (Date.now() >= deadline) {
          throw new Error(`Timed out waiting for cross-process ledger lock (${lockPath})`);
        }
        let reclaimedNow = false;
        let missingNow = false;
        try {
          const st = lstatSync(lockPath);
          if (st.isSymbolicLink()) {
            try {
              bestEffortRmWithRetry(lockPath);
              reclaimedNow = true;
            } catch {
              // Ignore symlink unlink race
            }
          } else {
            const ageMs = Date.now() - st.mtimeMs;
            let probeTok = '';
            let probeParsed = { sameHost: false, pid: Number.NaN };
            let deadOrInvalidHolder = false;
            try {
              probeTok = readFileSync(lockPath, 'utf8').trim();
              probeParsed = parseLockToken(probeTok);
            } catch {
              // Ignore probe read race
            }
            const probePid = probeParsed.pid;
            const holderConfirmedDead =
              probeParsed.sameHost && Number.isInteger(probePid) && probePid > 0 && isProcessDead(probePid);
            if (
              (ageMs > 250 && holderConfirmedDead) ||
              (ageMs > 2_000 && (!probeTok || !Number.isInteger(probePid) || probePid <= 0)) ||
              ageMs > 120_000
            ) {
              deadOrInvalidHolder = true;
            }
            if (deadOrInvalidHolder) {
              // Serialize stale-lock reclaim via secondary tokenized .reclaim mutex + inode/mtime/token/PID check
              const reclaimLock = `${lockPath}.reclaim`;
              const reclaimToken = `${LOCAL_HOST_NS}:${process.pid}:${randomUUID()}`;
              let acquiredReclaim = false;
              let reclaimFd: number | null = null;
              try {
                reclaimFd = openSync(reclaimLock, 'wx', 0o600);
                try {
                  writeFileSync(reclaimFd, `${reclaimToken}\n`, 'utf8');
                  closeSync(reclaimFd);
                  reclaimFd = null;
                  acquiredReclaim = true;
                } catch (reclaimWriteErr) {
                  if (reclaimFd !== null) {
                    try {
                      closeSync(reclaimFd);
                    } catch {
                      // Ignore
                    }
                  }
                  reclaimFd = null;
                  try {
                    bestEffortRmWithRetry(reclaimLock);
                  } catch {
                    // Ignore
                  }
                  throw reclaimWriteErr;
                }
                try {
                  const recheck = lstatSync(lockPath);
                  const rawTok = readFileSync(lockPath, 'utf8').trim();
                  const parsedHolder = parseLockToken(rawTok);
                  const holderPid = parsedHolder.pid;
                  const sameInode = recheck.ino === 0 || recheck.ino === st.ino;
                  const sameMtime = Math.abs(recheck.mtimeMs - st.mtimeMs) < 1;
                  const sameToken = rawTok === probeTok;
                  const recheckAgeMs = Date.now() - recheck.mtimeMs;
                  const recheckDead =
                    parsedHolder.sameHost && Number.isInteger(holderPid) && holderPid > 0 && isProcessDead(holderPid);
                  const recheckEmpty = recheckAgeMs > 2_000 && (!rawTok || !Number.isInteger(holderPid) || holderPid <= 0);
                  if (
                    !recheck.isSymbolicLink() &&
                    sameInode &&
                    sameMtime &&
                    sameToken &&
                    (recheckAgeMs > 120_000 || (recheckAgeMs > 250 && (recheckDead || recheckEmpty)))
                  ) {
                    const staleTombstone = `${lockPath}.stale.${randomUUID().slice(0, 8)}`;
                    renameSync(lockPath, staleTombstone);
                    bestEffortRmWithRetry(staleTombstone);
                    reclaimedNow = true;
                  }
                } catch (innerErr) {
                  if ((innerErr as NodeJS.ErrnoException)?.code === 'ENOENT') {
                    missingNow = true;
                  }
                }
              } catch (reclaimErr) {
                const reclaimCode = (reclaimErr as NodeJS.ErrnoException)?.code;
                if (this.readOnly && (reclaimCode === 'EACCES' || reclaimCode === 'EROFS' || reclaimCode === 'EPERM')) {
                  throw reclaimErr;
                }
                if (reclaimCode === 'EEXIST') {
                  try {
                    const rSt = lstatSync(reclaimLock);
                    const rAgeMs = Date.now() - rSt.mtimeMs;
                    let rDead = rSt.isSymbolicLink();
                    if (!rDead && rAgeMs > 250) {
                      try {
                        const rTok = readFileSync(reclaimLock, 'utf8').trim();
                        const rParsed = parseLockToken(rTok);
                        const rPid = rParsed.pid;
                        rDead =
                          (rParsed.sameHost && isProcessDead(rPid)) ||
                          (rAgeMs > 2_000 && (!rTok || !Number.isInteger(rPid) || rPid <= 0));
                      } catch {
                        // Ignore probe failure
                      }
                    }
                    if (rAgeMs > 3_500 || rDead) {
                      const curReclaim = lstatSync(reclaimLock);
                      if (
                        curReclaim.isSymbolicLink() ||
                        (curReclaim.ino === rSt.ino && Math.abs(curReclaim.mtimeMs - rSt.mtimeMs) < 1)
                      ) {
                        const staleReclaimTomb = `${reclaimLock}.stale.${randomUUID().slice(0, 8)}`;
                        renameSync(reclaimLock, staleReclaimTomb);
                        bestEffortRmWithRetry(staleReclaimTomb);
                      }
                    }
                  } catch {
                    // Ignore
                  }
                }
              } finally {
                if (reclaimFd !== null) {
                  try {
                    closeSync(reclaimFd);
                  } catch {
                    // Ignore
                  }
                }
                if (acquiredReclaim) {
                  try {
                    if (readFileSync(reclaimLock, 'utf8').trim() === reclaimToken) {
                      const relReclaimTomb = `${reclaimLock}.rel.${randomUUID().slice(0, 8)}`;
                      renameSync(reclaimLock, relReclaimTomb);
                      bestEffortRmWithRetry(relReclaimTomb);
                    }
                  } catch {
                    // Ignore
                  }
                }
              }
            }
          }
        } catch (statErr) {
          if ((statErr as NodeJS.ErrnoException)?.code === 'ENOENT') {
            missingNow = true;
          }
        }
        if ((reclaimedNow || missingNow) && Date.now() < deadline) {
          continue;
        }
        if (Date.now() >= deadline) {
          throw new Error(`Timed out waiting for cross-process ledger lock (${lockPath})`);
        }
        sleepSyncMs(delayMs);
        delayMs = Math.min(50, delayMs * 2);
      }
    }
  }

  private acquireCrossProcessLocks(): Array<{ path: string; token: string }> {
    const acquired: Array<{ path: string; token: string }> = [];
    try {
      for (const lp of this.lockPaths) {
        acquired.push(this.acquireSingleLock(lp));
      }
      return acquired;
    } catch (err) {
      this.releaseCrossProcessLocks(acquired);
      throw err;
    }
  }

  private releaseCrossProcessLocks(held: Array<{ path: string; token: string }>): void {
    for (let i = held.length - 1; i >= 0; i -= 1) {
      const { path, token } = held[i]!;
      for (let attempt = 0; attempt < 3; attempt += 1) {
        try {
          const st = lstatSync(path);
          if (!st.isSymbolicLink() && readFileSync(path, 'utf8').trim() === token) {
            const relTomb = `${path}.rel.${randomUUID().slice(0, 8)}`;
            renameSync(path, relTomb);
            bestEffortRmWithRetry(relTomb);
          }
          break;
        } catch (err) {
          const code = (err as NodeJS.ErrnoException)?.code;
          if ((code === 'EPERM' || code === 'EBUSY' || code === 'EACCES') && attempt < 2) {
            sleepSyncMs(15);
            continue;
          }
          break;
        }
      }
    }
  }

  private acquireLocksForRead(): Array<{ path: string; token: string }> {
    try {
      return this.acquireCrossProcessLocks();
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (this.readOnly && (code === 'EACCES' || code === 'EROFS' || code === 'EPERM' || code === 'ENOENT')) {
        return [];
      }
      throw err;
    }
  }

  private runInTransaction<T>(fn: () => { result: T; jsonlLine?: string }): T {
    if (this.readOnly) {
      throw new Error('QuantLedger is open in read-only mode.');
    }
    const heldLocks = this.acquireCrossProcessLocks();
    try {
      this.db.exec('BEGIN IMMEDIATE');
      let committedResult: { result: T; jsonlLine?: string };
      try {
        committedResult = fn();
        this.db.exec('COMMIT');
      } catch (err) {
        try {
          this.db.exec('ROLLBACK');
        } catch {
          // Already rolled back
        }
        throw err;
      }
      if (committedResult.jsonlLine && this.jsonlPath) {
        try {
          assertNotSymlinkPath(this.jsonlPath);
          const isNewJsonl = !existsSync(this.jsonlPath);
          const appendFlags =
            fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_APPEND | (fsConstants.O_NOFOLLOW ?? 0);
          const fd = openSync(this.jsonlPath, appendFlags, 0o600);
          try {
            writeFileSync(fd, `${committedResult.jsonlLine}\n`, 'utf8');
            fsyncSync(fd);
          } finally {
            closeSync(fd);
          }
          if (isNewJsonl) {
            bestEffortChmod(this.jsonlPath, 0o600);
            bestEffortFsyncDir(dirname(this.jsonlPath));
          }
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          throw new Error(`SQLite ledger committed, but JSONL mirror append failed (${this.jsonlPath}): ${msg}`);
        }
      }
      return committedResult.result;
    } finally {
      this.releaseCrossProcessLocks(heldLocks);
    }
  }

  private insertChainEventInTx(eventType: string, payload: unknown, createdUtc: string): { entrySha256: string; jsonlLine: string } {
    const headRow = this.db
      .prepare('SELECT entry_sha256 FROM ledger_chain ORDER BY seq DESC LIMIT 1')
      .get() as { entry_sha256: string } | undefined;
    const prevHash = headRow?.entry_sha256 ?? GENESIS_HASH;
    const payloadJson = canonicalJsonStringify({ eventType, createdUtc, payload });
    const entrySha256 = sha256Hex(`${prevHash}\n${payloadJson}`);

    const info = this.db
      .prepare(
        'INSERT INTO ledger_chain (prev_hash, event_type, payload_json, entry_sha256, created_utc) VALUES (?, ?, ?, ?, ?)'
      )
      .run(prevHash, eventType, payloadJson, entrySha256, createdUtc);

    const lineObj = {
      seq: Number(info.lastInsertRowid),
      prevHash,
      entrySha256,
      eventType,
      createdUtc,
      payload
    };

    return { entrySha256, jsonlLine: canonicalJsonStringify(lineObj) };
  }

  /** Atomically records a FinalVerdict in SQLite and appends a hash-chained JSONL entry. */
  recordVerdict(verdict: FinalVerdict): string {
    const entry = finiteOrNull(verdict.entry);
    const stop = finiteOrNull(verdict.stop);
    const target1 = finiteOrNull(verdict.target1);
    const target2 = finiteOrNull(verdict.target2);
    const pWinRaw = finiteOrNull(verdict.pWinRaw);
    const pWinCalibrated = finiteOrNull(verdict.pWinCalibrated);
    const expectedValueR = finiteOrNull(verdict.expectedValueR);
    const riskPct = finiteOrNull(verdict.sizing?.riskPctCapital);

    const status: 'OPEN' | 'SKIPPED' =
      verdict.verdict === 'NO-GO' ||
      verdict.decision === 'no trade' ||
      entry === null ||
      stop === null ||
      target1 === null
        ? 'SKIPPED'
        : 'OPEN';

    const sanitizedPayload = JSON.stringify(
      redactSecretsDeep({
        id: verdict.id,
        createdUtc: verdict.createdUtc,
        symbol: verdict.symbol,
        verdict: verdict.verdict,
        decision: verdict.decision,
        entry,
        stop,
        target1,
        target2,
        pWinRaw,
        pWinCalibrated,
        expectedValueR,
        sizing: verdict.sizing,
        factpackSha256: verdict.factpack.factpackSha256,
        proposal: {
          ...verdict.proposal,
          rawTextTruncated: undefined
        }
      })
    );

    return this.runInTransaction(() => {
      this.db
        .prepare(
          `INSERT INTO verdicts (
            id, created_utc, symbol, verdict, decision, entry, stop, target1, target2,
            p_win_raw, p_win_calibrated, expected_value_r, risk_pct, factpack_sha256, status, payload_json
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          verdict.id,
          verdict.createdUtc,
          verdict.symbol,
          verdict.verdict,
          verdict.decision,
          entry,
          stop,
          target1,
          target2,
          pWinRaw,
          pWinCalibrated,
          expectedValueR,
          riskPct,
          verdict.factpack.factpackSha256,
          status,
          sanitizedPayload
        );

      const chain = this.insertChainEventInTx(
        'VERDICT',
        {
          id: verdict.id,
          symbol: verdict.symbol,
          verdict: verdict.verdict,
          decision: verdict.decision,
          entry,
          stop,
          target1,
          target2,
          pWinRaw,
          pWinCalibrated,
          expectedValueR,
          riskPct,
          factpackSha256: verdict.factpack.factpackSha256
        },
        verdict.createdUtc
      );
      return { result: chain.entrySha256, jsonlLine: chain.jsonlLine };
    });
  }

  /** Inserts a synthetic historical resolved verdict atomically (for unit testing/import). */
  recordResolvedOutcomeForTest(input: {
    id: string;
    createdUtc: string;
    resolvedUtc: string;
    symbol: string;
    decision: 'long' | 'short';
    pWinCalibrated: number;
    outcome: 0 | 1;
    realizedR: number;
  }): void {
    const entry = 100;
    const stop = input.decision === 'long' ? 95 : 105;
    const target1 = input.decision === 'long' ? 110 : 90;
    const target2 = input.decision === 'long' ? 115 : 85;
    const payload = JSON.stringify(input);
    const factHash = sha256Hex(payload);

    this.runInTransaction(() => {
      this.db
        .prepare(
          `INSERT INTO verdicts (
            id, created_utc, symbol, verdict, decision, entry, stop, target1, target2,
            p_win_raw, p_win_calibrated, expected_value_r, factpack_sha256,
            status, outcome, realized_r, resolved_utc, resolved_reason, payload_json
          ) VALUES (?, ?, ?, 'GO', ?, ?, ?, ?, ?, ?, ?, ?, ?, 'RESOLVED', ?, ?, ?, 'historical_import', ?)`
        )
        .run(
          input.id,
          input.createdUtc,
          input.symbol,
          input.decision,
          entry,
          stop,
          target1,
          target2,
          input.pWinCalibrated,
          input.pWinCalibrated,
          1.0,
          factHash,
          input.outcome,
          input.realizedR,
          input.resolvedUtc,
          payload
        );

      const chain = this.insertChainEventInTx(
        'RESOLUTION',
        {
          ...input,
          entry,
          stop,
          target1,
          target2,
          pWinRaw: input.pWinCalibrated,
          expectedValueR: 1.0,
          reason: 'historical_import',
          riskPct: null,
          factpackSha256: factHash
        },
        input.resolvedUtc
      );
      return { result: undefined, jsonlLine: chain.jsonlLine };
    });
  }

  private verifyLedgerSnapshot(
    rows: Array<{
      seq: number;
      prev_hash: string;
      event_type: string;
      payload_json: string;
      entry_sha256: string;
      created_utc: string;
    }>,
    dbVerdictRows: Array<{
      id: string;
      created_utc: string;
      symbol: string;
      verdict: string;
      decision: string;
      entry: number | null;
      stop: number | null;
      target1: number | null;
      target2: number | null;
      p_win_raw: number | null;
      p_win_calibrated: number | null;
      expected_value_r: number | null;
      risk_pct: number | null;
      factpack_sha256: string;
      status: string;
      outcome: number | null;
      realized_r: number | null;
      resolved_utc: string | null;
      resolved_reason: string | null;
    }>,
    opts: { skipJsonl?: boolean } = {}
  ): ChainVerificationResult {
    const expectedVerdicts = new Map<
      string,
      {
        createdUtc: string;
        symbol: string;
        verdict: string;
        decision: string;
        entry: number | null;
        stop: number | null;
        target1: number | null;
        target2?: number | null;
        pWinRaw?: number | null;
        pWinCalibrated: number | null;
        expectedValueR?: number | null;
        riskPct: number | null;
        factpackSha256: string;
        status: string;
        outcome: number | null;
        realizedR: number | null;
        resolvedUtc: string | null;
        resolvedReason?: string | null;
      }
    >();
    const terminalIds = new Set<string>();

    let expectedPrev = GENESIS_HASH;
    for (const row of rows) {
      if (row.prev_hash !== expectedPrev) {
        return {
          valid: false,
          entries: rows.length,
          headSha256: expectedPrev,
          brokenSeq: row.seq,
          error: `prev_hash mismatch at seq ${row.seq}`
        };
      }
      const recomputed = sha256Hex(`${row.prev_hash}\n${row.payload_json}`);
      if (recomputed !== row.entry_sha256) {
        return {
          valid: false,
          entries: rows.length,
          headSha256: expectedPrev,
          brokenSeq: row.seq,
          error: `entry_sha256 tamper detected at seq ${row.seq}`
        };
      }
      try {
        const ev = JSON.parse(row.payload_json) as {
          eventType: string;
          createdUtc?: string;
          payload: Record<string, unknown>;
        };
        if (ev.eventType !== row.event_type || ev.createdUtc !== row.created_utc) {
          return {
            valid: false,
            entries: rows.length,
            headSha256: expectedPrev,
            brokenSeq: row.seq,
            error: `ledger_chain metadata mismatch against payload_json at seq ${row.seq}`
          };
        }
        const p = ev.payload ?? {};
        const vid = typeof p.id === 'string' ? p.id : '';
        if (ev.eventType === 'VERDICT' && vid) {
          if (expectedVerdicts.has(vid) || terminalIds.has(vid)) {
            return {
              valid: false,
              entries: rows.length,
              headSha256: expectedPrev,
              brokenSeq: row.seq,
              error: `Duplicate VERDICT event for id ${vid} at seq ${row.seq}`
            };
          }
          const v = String(p.verdict ?? '');
          const d = String(p.decision ?? '');
          const status =
            v === 'NO-GO' || d === 'no trade' || p.entry == null || p.stop == null || p.target1 == null
              ? 'SKIPPED'
              : 'OPEN';
          if (status === 'SKIPPED') {
            terminalIds.add(vid);
          }
          expectedVerdicts.set(vid, {
            createdUtc: typeof ev.createdUtc === 'string' ? ev.createdUtc : '',
            symbol: String(p.symbol ?? ''),
            verdict: v,
            decision: d,
            entry: typeof p.entry === 'number' ? p.entry : null,
            stop: typeof p.stop === 'number' ? p.stop : null,
            target1: typeof p.target1 === 'number' ? p.target1 : null,
            target2: 'target2' in p ? (typeof p.target2 === 'number' ? p.target2 : null) : undefined,
            pWinRaw: 'pWinRaw' in p ? (typeof p.pWinRaw === 'number' ? p.pWinRaw : null) : undefined,
            pWinCalibrated: typeof p.pWinCalibrated === 'number' ? p.pWinCalibrated : null,
            expectedValueR: 'expectedValueR' in p ? (typeof p.expectedValueR === 'number' ? p.expectedValueR : null) : undefined,
            riskPct: typeof p.riskPct === 'number' ? p.riskPct : null,
            factpackSha256: typeof p.factpackSha256 === 'string' ? p.factpackSha256 : '',
            status,
            outcome: null,
            realizedR: null,
            resolvedUtc: null,
            resolvedReason: null
          });
        } else if (ev.eventType === 'RESOLUTION' && vid) {
          if (terminalIds.has(vid)) {
            return {
              valid: false,
              entries: rows.length,
              headSha256: expectedPrev,
              brokenSeq: row.seq,
              error: `Duplicate terminal event for id ${vid} at seq ${row.seq}`
            };
          }
          terminalIds.add(vid);
          const cur = expectedVerdicts.get(vid);
          const outVal = typeof p.outcome === 'number' ? p.outcome : null;
          const rVal = typeof p.realizedR === 'number' ? p.realizedR : null;
          const resUtc =
            typeof p.resolvedUtc === 'string'
              ? p.resolvedUtc
              : typeof ev.createdUtc === 'string'
                ? ev.createdUtc
                : null;
          const resReason = 'reason' in p ? (typeof p.reason === 'string' ? p.reason : null) : undefined;
          if (cur) {
            cur.status = 'RESOLVED';
            cur.outcome = outVal;
            cur.realizedR = rVal;
            cur.resolvedUtc = resUtc;
            cur.resolvedReason = resReason;
          } else {
            expectedVerdicts.set(vid, {
              createdUtc: typeof p.createdUtc === 'string' ? p.createdUtc : '',
              symbol: String(p.symbol ?? ''),
              verdict: 'GO',
              decision: String(p.decision ?? 'long'),
              entry: typeof p.entry === 'number' ? p.entry : null,
              stop: typeof p.stop === 'number' ? p.stop : null,
              target1: typeof p.target1 === 'number' ? p.target1 : null,
              target2: 'target2' in p ? (typeof p.target2 === 'number' ? p.target2 : null) : undefined,
              pWinRaw: 'pWinRaw' in p ? (typeof p.pWinRaw === 'number' ? p.pWinRaw : null) : undefined,
              pWinCalibrated: typeof p.pWinCalibrated === 'number' ? p.pWinCalibrated : null,
              expectedValueR: 'expectedValueR' in p ? (typeof p.expectedValueR === 'number' ? p.expectedValueR : null) : undefined,
              riskPct: typeof p.riskPct === 'number' ? p.riskPct : null,
              factpackSha256: typeof p.factpackSha256 === 'string' ? p.factpackSha256 : '',
              status: 'RESOLVED',
              outcome: outVal,
              realizedR: rVal,
              resolvedUtc: resUtc,
              resolvedReason: resReason
            });
          }
        } else if (ev.eventType === 'EXPIRATION' && vid) {
          if (terminalIds.has(vid)) {
            return {
              valid: false,
              entries: rows.length,
              headSha256: expectedPrev,
              brokenSeq: row.seq,
              error: `Duplicate terminal event for id ${vid} at seq ${row.seq}`
            };
          }
          const cur = expectedVerdicts.get(vid);
          if (!cur) {
            return {
              valid: false,
              entries: rows.length,
              headSha256: expectedPrev,
              brokenSeq: row.seq,
              error: `EXPIRATION references missing verdict id ${vid} at seq ${row.seq}`
            };
          }
          terminalIds.add(vid);
          const resUtc =
            typeof p.resolvedUtc === 'string'
              ? p.resolvedUtc
              : typeof ev.createdUtc === 'string'
                ? ev.createdUtc
                : null;
          cur.status = 'EXPIRED';
          cur.outcome = null;
          cur.realizedR = null;
          cur.resolvedUtc = resUtc;
          cur.resolvedReason = 'reason' in p ? (typeof p.reason === 'string' ? p.reason : null) : undefined;
        } else {
          return {
            valid: false,
            entries: rows.length,
            headSha256: expectedPrev,
            brokenSeq: row.seq,
            error: `Unknown or invalid ledger eventType "${ev.eventType}" at seq ${row.seq}`
          };
        }
      } catch {
        return {
          valid: false,
          entries: rows.length,
          headSha256: expectedPrev,
          brokenSeq: row.seq,
          error: `Corrupt payload_json in ledger_chain at seq ${row.seq}`
        };
      }
      expectedPrev = row.entry_sha256;
    }

    if (dbVerdictRows.length !== expectedVerdicts.size) {
      return {
        valid: false,
        entries: rows.length,
        headSha256: expectedPrev,
        error: `SQLite verdicts row count (${dbVerdictRows.length}) diverges from ledger_chain (${expectedVerdicts.size})`
      };
    }

    for (const vr of dbVerdictRows) {
      const exp = expectedVerdicts.get(vr.id);
      if (
        !exp ||
        exp.createdUtc !== vr.created_utc ||
        exp.symbol !== vr.symbol ||
        exp.verdict !== vr.verdict ||
        exp.decision !== vr.decision ||
        !sameNullableNum(exp.entry, vr.entry) ||
        !sameNullableNum(exp.stop, vr.stop) ||
        !sameNullableNum(exp.target1, vr.target1) ||
        (exp.target2 !== undefined && !sameNullableNum(exp.target2, vr.target2)) ||
        (exp.pWinRaw !== undefined && !sameNullableNum(exp.pWinRaw, vr.p_win_raw)) ||
        !sameNullableNum(exp.pWinCalibrated, vr.p_win_calibrated) ||
        (exp.expectedValueR !== undefined && !sameNullableNum(exp.expectedValueR, vr.expected_value_r)) ||
        !sameNullableNum(exp.riskPct, vr.risk_pct) ||
        exp.factpackSha256 !== vr.factpack_sha256 ||
        exp.status !== vr.status ||
        !sameNullableNum(exp.outcome, vr.outcome) ||
        !sameNullableNum(exp.realizedR, vr.realized_r) ||
        exp.resolvedUtc !== vr.resolved_utc ||
        (exp.resolvedReason !== undefined && !sameNullableStr(exp.resolvedReason, vr.resolved_reason))
      ) {
        return {
          valid: false,
          entries: rows.length,
          headSha256: expectedPrev,
          error: `SQLite verdicts table tampered or out of sync with ledger_chain for id ${vr.id}`
        };
      }
    }

    if (!opts.skipJsonl && this.jsonlPath) {
      assertNotSymlinkPath(this.jsonlPath);
      if (rows.length > 0 && !existsSync(this.jsonlPath)) {
        return {
          valid: false,
          entries: rows.length,
          headSha256: expectedPrev,
          error: `JSONL mirror missing (${this.jsonlPath}) while SQLite has ${rows.length} entries`
        };
      }
      if (existsSync(this.jsonlPath)) {
        const lines = readFileSync(this.jsonlPath, 'utf8')
          .split('\n')
          .map((l) => l.trim())
          .filter(Boolean);
        if (lines.length !== rows.length) {
          return {
            valid: false,
            entries: rows.length,
            headSha256: expectedPrev,
            error: `JSONL length (${lines.length}) diverges from SQLite chain (${rows.length})`
          };
        }
        let jsonlPrev = GENESIS_HASH;
        for (let i = 0; i < lines.length; i += 1) {
          try {
            const parsed = JSON.parse(lines[i]) as {
              seq: number;
              prevHash: string;
              entrySha256: string;
              eventType: string;
              createdUtc: string;
              payload: unknown;
            };
            const row = rows[i]!;
            const payloadJson = canonicalJsonStringify({
              eventType: parsed.eventType,
              createdUtc: parsed.createdUtc,
              payload: parsed.payload
            });
            const expectedEntry = sha256Hex(`${jsonlPrev}\n${payloadJson}`);
            if (
              parsed.seq !== row.seq ||
              parsed.prevHash !== jsonlPrev ||
              parsed.entrySha256 !== expectedEntry ||
              parsed.entrySha256 !== row.entry_sha256
            ) {
              return {
                valid: false,
                entries: rows.length,
                headSha256: expectedPrev,
                brokenSeq: parsed.seq ?? i + 1,
                error: `JSONL/SQLite hash tamper or divergence detected at seq ${row.seq}`
              };
            }
            jsonlPrev = parsed.entrySha256;
          } catch {
            return {
              valid: false,
              entries: rows.length,
              headSha256: expectedPrev,
              brokenSeq: i + 1,
              error: `Malformed JSONL entry at line ${i + 1}`
            };
          }
        }
      }
    }

    return {
      valid: true,
      entries: rows.length,
      headSha256: expectedPrev
    };
  }

  /** Verifies the SQLite hash chain and, if configured, the sibling JSONL file inside a locked consistent snapshot. */
  verifyLedgerChain(): ChainVerificationResult {
    const heldLocks = this.acquireLocksForRead();
    try {
      let res!: { valid: boolean; entries: number; headSha256: string; brokenSeq?: number; error?: string };
      for (let attempt = 0; attempt < 2; attempt += 1) {
        this.db.exec('BEGIN DEFERRED');
        try {
          const rows = this.db
            .prepare('SELECT seq, prev_hash, event_type, payload_json, entry_sha256, created_utc FROM ledger_chain ORDER BY seq ASC')
            .all() as Parameters<QuantLedger['verifyLedgerSnapshot']>[0];
          const dbVerdictRows = this.db
            .prepare(
              `SELECT id, created_utc, symbol, verdict, decision, entry, stop, target1, target2,
                      p_win_raw, p_win_calibrated, expected_value_r, risk_pct, factpack_sha256,
                      status, outcome, realized_r, resolved_utc, resolved_reason
               FROM verdicts`
            )
            .all() as Parameters<QuantLedger['verifyLedgerSnapshot']>[1];
          res = this.verifyLedgerSnapshot(rows, dbVerdictRows);
          this.db.exec('COMMIT');
        } catch (err) {
          try {
            this.db.exec('ROLLBACK');
          } catch {
            // Ignore rollback error
          }
          throw err;
        }
        if (
          attempt === 0 &&
          this.readOnly &&
          heldLocks.length === 0 &&
          !res.valid &&
          /(?:JSONL length \(\d+\) diverges from SQLite chain \(\d+\)|JSONL mirror missing|Malformed JSONL entry)/.test(res.error ?? '')
        ) {
          sleepSyncMs(25);
          continue;
        }
        break;
      }
      return res;
    } finally {
      this.releaseCrossProcessLocks(heldLocks);
    }
  }

  /** Summarizes historical Brier score calibration, humility shrinkage, rolling 24h loss, and loss streak. */
  getCalibrationSummary(nowUtcMs = Date.now()): CalibrationSummary {
    const heldLocks = this.acquireLocksForRead();
    let countRow!: { cnt: number };
    let expiredRow!: { cnt: number };
    let resolvedRows!: Array<{
      p_win_calibrated: number | null;
      outcome: number;
      realized_r: number | null;
      risk_pct: number | null;
      resolved_utc: string | null;
    }>;
    let chainRows: Parameters<QuantLedger['verifyLedgerSnapshot']>[0];
    let dbVerdictRows: Parameters<QuantLedger['verifyLedgerSnapshot']>[1];

    let chain!: ReturnType<QuantLedger['verifyLedgerSnapshot']>;

    try {
      for (let attempt = 0; attempt < 2; attempt += 1) {
        this.db.exec('BEGIN DEFERRED');
        try {
          countRow = this.db.prepare('SELECT COUNT(*) AS cnt FROM verdicts').get() as { cnt: number };
          expiredRow = this.db
            .prepare("SELECT COUNT(*) AS cnt FROM verdicts WHERE status = 'EXPIRED'")
            .get() as { cnt: number };
          resolvedRows = this.db
            .prepare(
              `SELECT p_win_calibrated, outcome, realized_r, risk_pct, resolved_utc
               FROM verdicts
               WHERE status = 'RESOLVED' AND outcome IS NOT NULL
               ORDER BY julianday(resolved_utc) ASC, julianday(created_utc) ASC, rowid ASC`
            )
            .all() as typeof resolvedRows;
          chainRows = this.db
            .prepare('SELECT seq, prev_hash, event_type, payload_json, entry_sha256, created_utc FROM ledger_chain ORDER BY seq ASC')
            .all() as typeof chainRows;
          dbVerdictRows = this.db
            .prepare(
              `SELECT id, created_utc, symbol, verdict, decision, entry, stop, target1, target2,
                      p_win_raw, p_win_calibrated, expected_value_r, risk_pct, factpack_sha256,
                      status, outcome, realized_r, resolved_utc, resolved_reason
               FROM verdicts`
            )
            .all() as typeof dbVerdictRows;
          chain = this.verifyLedgerSnapshot(chainRows, dbVerdictRows);
          this.db.exec('COMMIT');
        } catch (err) {
          try {
            this.db.exec('ROLLBACK');
          } catch {
            // Ignore rollback error
          }
          throw err;
        }
        if (
          attempt === 0 &&
          this.readOnly &&
          heldLocks.length === 0 &&
          !chain.valid &&
          /(?:JSONL length \(\d+\) diverges from SQLite chain \(\d+\)|JSONL mirror missing|Malformed JSONL entry)/.test(chain.error ?? '')
        ) {
          sleepSyncMs(25);
          continue;
        }
        break;
      }
      let resolvedCount = 0;
      let wins = 0;
      let losses = 0;
      let brierSum = 0;
      let brierOutcomeSum = 0;
      let brierCount = 0;
      let predSum = 0;
      let consecutiveLosses = 0;
      let todayRealizedLossPct = 0;
      let todayFallbackLossR = 0;
      let todayRealizedLossR = 0;
      let lastLossUtc: string | null = null;

      for (const r of resolvedRows) {
        const resolvedMs = r.resolved_utc ? Date.parse(r.resolved_utc) : Number.NaN;
        if (Number.isFinite(resolvedMs) && resolvedMs > nowUtcMs) {
          continue;
        }
        resolvedCount += 1;
        if (r.outcome >= 0.5) {
          wins += 1;
          consecutiveLosses = 0;
        } else {
          losses += 1;
          consecutiveLosses += 1;
          if (r.resolved_utc) {
            lastLossUtc = r.resolved_utc;
            if (Number.isFinite(resolvedMs)) {
              const ageMs = nowUtcMs - resolvedMs;
              if (ageMs >= 0 && ageMs <= 86_400_000 && r.realized_r !== null && r.realized_r < 0) {
                const absR = Math.abs(r.realized_r);
                todayRealizedLossR += absR;
                if (r.risk_pct !== null && Number.isFinite(r.risk_pct)) {
                  todayRealizedLossPct += absR * r.risk_pct;
                } else {
                  todayFallbackLossR += absR;
                }
              }
            }
          }
        }

        if (r.p_win_calibrated !== null && Number.isFinite(r.p_win_calibrated)) {
          const diff = r.p_win_calibrated - r.outcome;
          brierSum += diff * diff;
          brierOutcomeSum += r.outcome;
          predSum += r.p_win_calibrated;
          brierCount += 1;
        }
      }

      const hitRate = resolvedCount > 0 ? round4(wins / resolvedCount) : null;
      const meanPredictedPWin = brierCount > 0 ? round4(predSum / brierCount) : null;
      const brierEmpRate = brierCount > 0 ? round4(brierOutcomeSum / brierCount) : null;
      const brierScore = brierCount > 0 ? round4(brierSum / brierCount) : null;
      const calibrationBias =
        meanPredictedPWin !== null && brierEmpRate !== null ? round4(meanPredictedPWin - brierEmpRate) : 0;

      let shrinkageFactor = 1.0;
      if (brierCount >= 5 && brierScore !== null) {
        // Penalize only excess Brier calibration error above uniform 0.25 coin flip (avoid double-counting bias penalty applied in laws.ts)
        const brierPenalty = Math.max(0, brierScore - 0.25) * 1.25;
        shrinkageFactor = round4(Math.max(0.7, Math.min(1.0, 1.0 - brierPenalty)));
      }

      return {
        totalVerdicts: countRow.cnt,
        resolvedCount,
        expiredCount: expiredRow.cnt,
        wins,
        losses,
        hitRate,
        meanPredictedPWin,
        brierScore,
        calibrationBias,
        shrinkageFactor,
        consecutiveLosses,
        todayRealizedLossPct: round4(todayRealizedLossPct),
        todayFallbackLossR: round4(todayFallbackLossR),
        todayRealizedLossR: round4(todayRealizedLossR),
        lastLossUtc,
        ledgerChainValid: chain.valid,
        ledgerEntries: chain.entries,
        ledgerHeadSha256: chain.headSha256
      };
    } finally {
      this.releaseCrossProcessLocks(heldLocks);
    }
  }

  /**
   * Evaluates open verdicts against subsequent daily bars.
   * Requires limit entry touch before resolving stop/target1 hits, resolves same-bar ambiguity
   * conservatively as a loss (-1R), and expires unfilled proposals after 30 days.
   */
  async resolveOpenVerdicts(
    fetcher: (symbol: string) => Promise<OhlcvBar[]> = async (sym) => {
      const res = await fetchDailyBars(sym);
      return res.bars;
    },
    nowUtc = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
    opts: { deadlineMs?: number } = {}
  ): Promise<{
    resolvedNow: number;
    expiredNow: number;
    summary: CalibrationSummary;
    fetchErrors: Array<{ symbol: string; error: string }>;
  }> {
    if (this.readOnly) {
      throw new Error('QuantLedger cannot resolve verdicts in read-only mode.');
    }
    const openRows = this.db
      .prepare(
        `SELECT id, created_utc, symbol, decision, entry, stop, target1
         FROM verdicts
         WHERE status = 'OPEN' AND entry IS NOT NULL AND stop IS NOT NULL AND target1 IS NOT NULL`
      )
      .all() as Array<{
      id: string;
      created_utc: string;
      symbol: string;
      decision: 'long' | 'short';
      entry: number;
      stop: number;
      target1: number;
    }>;

    const barsBySymbol = new Map<string, OhlcvBar[] | null>();
    const fetchErrors: Array<{ symbol: string; error: string }> = [];
    let resolvedNow = 0;
    let expiredNow = 0;
    const nowEpoch = Date.parse(nowUtc);

    for (const row of openRows) {
      if (opts.deadlineMs !== undefined && Date.now() > opts.deadlineMs) break;
      let bars = barsBySymbol.get(row.symbol);
      if (bars === undefined) {
        try {
          bars = await fetcher(row.symbol);
        } catch (err) {
          bars = null;
          fetchErrors.push({
            symbol: row.symbol,
            error: err instanceof Error ? err.message : String(err)
          });
        }
        barsBySymbol.set(row.symbol, bars);
      }
      if (opts.deadlineMs !== undefined && Date.now() > opts.deadlineMs) break;
      // Fail-safe: never mark orders expired or resolved if market data fetch failed or returned no bars
      if (!bars || bars.length === 0) continue;

      const sortedBars = normalizeAndDedupeBars(bars);
      if (sortedBars.length === 0) continue;
      const createdDate = row.created_utc.slice(0, 10);
      const createdEpoch = Date.parse(row.created_utc);
      const risk = Math.abs(row.entry - row.stop);
      if (risk <= 0) continue;

      let filled = false;
      let filledEpochMs: number | null = null;
      let resolvedStatus: 'RESOLVED' | 'EXPIRED' | null = null;
      let resolvedOutcome: number | null = null;
      let resolvedR: number | null = null;
      let resolvedReason: string | null = null;
      let resolvedBarDate: string | null = null;
      let latestEligibleBarEpoch = Number.NaN;

      for (const bar of sortedBars) {
        const barEpochMs = getAssetBarCloseStamp(row.symbol, bar.date).epochMs;
        if (Number.isFinite(barEpochMs) && Number.isFinite(nowEpoch) && barEpochMs > nowEpoch) continue;
        if (Number.isFinite(barEpochMs) && (!Number.isFinite(latestEligibleBarEpoch) || barEpochMs > latestEligibleBarEpoch)) {
          latestEligibleBarEpoch = barEpochMs;
        }
        if (bar.date <= createdDate) continue;
        if (
          !filled &&
          Number.isFinite(barEpochMs) &&
          Number.isFinite(createdEpoch) &&
          (barEpochMs - createdEpoch) / 86_400_000 > MAX_OPEN_DAYS_BEFORE_EXPIRY
        ) {
          resolvedStatus = 'EXPIRED';
          resolvedReason = 'unfilled_entry_expired';
          resolvedBarDate = bar.date;
          break;
        }
        if (
          filled &&
          filledEpochMs !== null &&
          Number.isFinite(barEpochMs) &&
          (barEpochMs - filledEpochMs) / 86_400_000 > MAX_FILLED_DAYS_BEFORE_EXPIRY
        ) {
          resolvedStatus = 'EXPIRED';
          resolvedReason = 'filled_position_expired';
          resolvedBarDate = bar.date;
          break;
        }

        let justFilled = false;
        let openedAtOrBeyondEntry = false;
        if (!filled) {
          const entryTouched =
            row.decision === 'long' ? bar.low <= row.entry : bar.high >= row.entry;
          if (!entryTouched) continue;
          const gapInvalidatedBeforeFill =
            row.decision === 'long' ? bar.open <= row.stop : bar.open >= row.stop;
          if (gapInvalidatedBeforeFill) {
            resolvedStatus = 'EXPIRED';
            resolvedReason = 'setup_invalidated_before_fill';
            resolvedBarDate = bar.date;
            break;
          }
          filled = true;
          filledEpochMs = Number.isFinite(barEpochMs) ? barEpochMs : createdEpoch;
          justFilled = true;
          openedAtOrBeyondEntry =
            row.decision === 'long' ? bar.open <= row.entry : bar.open >= row.entry;
        }

        // Overnight gap loss only applies when already holding an open position from a prior closed bar
        const gappedPastStopWhileHeld =
          !justFilled && (row.decision === 'long' ? bar.open <= row.stop : bar.open >= row.stop);
        if (gappedPastStopWhileHeld) {
          const gapDist = Math.abs(bar.open - row.entry);
          resolvedStatus = 'RESOLVED';
          resolvedOutcome = 0;
          resolvedR = round4(-Math.max(1, gapDist / risk));
          resolvedReason = 'overnight_gap_past_stop';
          resolvedBarDate = bar.date;
          break;
        }

        if (row.decision === 'long') {
          const hitStop = bar.low <= row.stop;
          const hitTarget = bar.high >= row.target1;
          if (hitStop && hitTarget) {
            resolvedStatus = 'RESOLVED';
            resolvedOutcome = 0;
            resolvedR = -1;
            resolvedReason = 'same_bar_stop_and_target_conservative_loss';
            resolvedBarDate = bar.date;
            break;
          }
          if (hitStop) {
            resolvedStatus = 'RESOLVED';
            resolvedOutcome = 0;
            resolvedR = -1;
            resolvedReason = 'stop_hit';
            resolvedBarDate = bar.date;
            break;
          }
          if (hitTarget && (!justFilled || openedAtOrBeyondEntry)) {
            resolvedStatus = 'RESOLVED';
            resolvedOutcome = 1;
            resolvedR = round4((row.target1 - row.entry) / risk);
            resolvedReason = 'target1_hit';
            resolvedBarDate = bar.date;
            break;
          }
        } else {
          const hitStop = bar.high >= row.stop;
          const hitTarget = bar.low <= row.target1;
          if (hitStop && hitTarget) {
            resolvedStatus = 'RESOLVED';
            resolvedOutcome = 0;
            resolvedR = -1;
            resolvedReason = 'same_bar_stop_and_target_conservative_loss';
            resolvedBarDate = bar.date;
            break;
          }
          if (hitStop) {
            resolvedStatus = 'RESOLVED';
            resolvedOutcome = 0;
            resolvedR = -1;
            resolvedReason = 'stop_hit';
            resolvedBarDate = bar.date;
            break;
          }
          if (hitTarget && (!justFilled || openedAtOrBeyondEntry)) {
            resolvedStatus = 'RESOLVED';
            resolvedOutcome = 1;
            resolvedR = round4((row.entry - row.target1) / risk);
            resolvedReason = 'target1_hit';
            resolvedBarDate = bar.date;
            break;
          }
        }
      }

      const rawStamp = resolvedBarDate ? getAssetBarCloseStamp(row.symbol, resolvedBarDate).iso : nowUtc;
      const rawStampEpoch = Date.parse(rawStamp);
      const resolvedStamp =
        Number.isFinite(rawStampEpoch) && Number.isFinite(nowEpoch) && rawStampEpoch > nowEpoch ? nowUtc : rawStamp;

      if (resolvedStatus === 'RESOLVED' && resolvedOutcome !== null && resolvedR !== null && resolvedReason !== null) {
        const updated = this.runInTransaction(() => {
          const info = this.db
            .prepare(
              `UPDATE verdicts
               SET status = 'RESOLVED', outcome = ?, realized_r = ?, resolved_utc = ?, resolved_reason = ?
               WHERE id = ? AND status = 'OPEN'`
            )
            .run(resolvedOutcome, resolvedR, resolvedStamp, resolvedReason, row.id);
          if (Number(info.changes) !== 1) {
            return { result: false };
          }
          const chain = this.insertChainEventInTx(
            'RESOLUTION',
            {
              id: row.id,
              symbol: row.symbol,
              outcome: resolvedOutcome,
              realizedR: resolvedR,
              reason: resolvedReason,
              resolvedUtc: resolvedStamp
            },
            resolvedStamp
          );
          return { result: true, jsonlLine: chain.jsonlLine };
        });
        if (updated) resolvedNow += 1;
      } else if (resolvedStatus === 'EXPIRED' && resolvedReason !== null) {
        const updated = this.runInTransaction(() => {
          const info = this.db
            .prepare(
              `UPDATE verdicts
               SET status = 'EXPIRED', resolved_utc = ?, resolved_reason = ?
               WHERE id = ? AND status = 'OPEN'`
            )
            .run(resolvedStamp, resolvedReason, row.id);
          if (Number(info.changes) !== 1) {
            return { result: false };
          }
          const chain = this.insertChainEventInTx(
            'EXPIRATION',
            { id: row.id, symbol: row.symbol, reason: resolvedReason, resolvedUtc: resolvedStamp },
            resolvedStamp
          );
          return { result: true, jsonlLine: chain.jsonlLine };
        });
        if (updated) expiredNow += 1;
      } else if (Number.isFinite(nowEpoch) && Number.isFinite(createdEpoch)) {
        const barFeedFreshForWindow =
          Number.isFinite(latestEligibleBarEpoch) &&
          latestEligibleBarEpoch <= nowEpoch + 86_400_000 &&
          (nowEpoch - latestEligibleBarEpoch) / 86_400_000 <= 7;
        const ageDays = (nowEpoch - createdEpoch) / 86_400_000;
        const heldDays = filled && filledEpochMs !== null ? (nowEpoch - filledEpochMs) / 86_400_000 : 0;
        const shouldExpireUnfilled = !filled && barFeedFreshForWindow && ageDays > MAX_OPEN_DAYS_BEFORE_EXPIRY;
        const shouldExpireFilled = filled && barFeedFreshForWindow && heldDays > MAX_FILLED_DAYS_BEFORE_EXPIRY;
        if (shouldExpireUnfilled || shouldExpireFilled) {
          const expReason = shouldExpireUnfilled ? 'unfilled_entry_expired' : 'filled_position_expired';
          const updated = this.runInTransaction(() => {
            const info = this.db
              .prepare(
                `UPDATE verdicts
                 SET status = 'EXPIRED', resolved_utc = ?, resolved_reason = ?
                 WHERE id = ? AND status = 'OPEN'`
              )
              .run(nowUtc, expReason, row.id);
            if (Number(info.changes) !== 1) {
              return { result: false };
            }
            const chain = this.insertChainEventInTx(
              'EXPIRATION',
              { id: row.id, symbol: row.symbol, reason: expReason, resolvedUtc: nowUtc },
              nowUtc
            );
            return { result: true, jsonlLine: chain.jsonlLine };
          });
          if (updated) expiredNow += 1;
        }
      }
    }

    return {
      resolvedNow,
      expiredNow,
      summary: this.getCalibrationSummary(Number.isFinite(nowEpoch) ? nowEpoch : Date.now()),
      fetchErrors
    };
  }

  /** Lists recent verdict summaries from newest to oldest. */
  listVerdicts(limit = 25): StoredVerdictRow[] {
    const safeLimit = Number.isFinite(limit) ? Math.floor(limit) : 25;
    const cap = Math.max(1, Math.min(safeLimit, 200));
    const rows = this.db
      .prepare(
        `SELECT id, created_utc, symbol, verdict, decision, entry, stop, target1, target2,
                p_win_raw, p_win_calibrated, expected_value_r, factpack_sha256,
                status, outcome, realized_r, resolved_utc, resolved_reason
         FROM verdicts
         ORDER BY julianday(created_utc) DESC, rowid DESC
         LIMIT ?`
      )
      .all(cap) as Array<{
      id: string;
      created_utc: string;
      symbol: string;
      verdict: VerdictDecision;
      decision: TradeDirection;
      entry: number | null;
      stop: number | null;
      target1: number | null;
      target2: number | null;
      p_win_raw: number | null;
      p_win_calibrated: number | null;
      expected_value_r: number | null;
      factpack_sha256: string;
      status: 'OPEN' | 'RESOLVED' | 'EXPIRED' | 'SKIPPED';
      outcome: number | null;
      realized_r: number | null;
      resolved_utc: string | null;
      resolved_reason: string | null;
    }>;

    return rows.map((r) => ({
      id: r.id,
      createdUtc: r.created_utc,
      symbol: r.symbol,
      verdict: r.verdict,
      decision: r.decision,
      entry: r.entry,
      stop: r.stop,
      target1: r.target1,
      target2: r.target2,
      pWinRaw: r.p_win_raw,
      pWinCalibrated: r.p_win_calibrated,
      expectedValueR: r.expected_value_r,
      factpackSha256: r.factpack_sha256,
      status: r.status,
      outcome: r.outcome,
      realizedR: r.realized_r,
      resolvedUtc: r.resolved_utc,
      resolvedReason: r.resolved_reason
    }));
  }

  /** Rebuilds the sibling JSONL mirror atomically under cross-process lock strictly from a verified SQLite ledger_chain. */
  repairJsonlFromSqlite(): number {
    if (this.readOnly) {
      throw new Error('QuantLedger cannot repair JSONL in read-only mode.');
    }
    if (!this.jsonlPath) return 0;
    const heldLocks = this.acquireCrossProcessLocks();
    try {
      this.db.exec('BEGIN DEFERRED');
      let rows: Parameters<QuantLedger['verifyLedgerSnapshot']>[0];
      let dbVerdictRows: Parameters<QuantLedger['verifyLedgerSnapshot']>[1];
      try {
        rows = this.db
          .prepare('SELECT seq, prev_hash, event_type, payload_json, entry_sha256, created_utc FROM ledger_chain ORDER BY seq ASC')
          .all() as typeof rows;
        dbVerdictRows = this.db
          .prepare(
            `SELECT id, created_utc, symbol, verdict, decision, entry, stop, target1, target2,
                    p_win_raw, p_win_calibrated, expected_value_r, risk_pct, factpack_sha256,
                    status, outcome, realized_r, resolved_utc, resolved_reason
             FROM verdicts`
          )
          .all() as typeof dbVerdictRows;
        this.db.exec('COMMIT');
      } catch (err) {
        try {
          this.db.exec('ROLLBACK');
        } catch {
          // Ignore rollback error
        }
        throw err;
      }

      const integrity = this.verifyLedgerSnapshot(rows, dbVerdictRows, { skipJsonl: true });
      if (!integrity.valid) {
        throw new Error(`Cannot rebuild JSONL mirror: ${integrity.error ?? 'SQLite ledger integrity check failed'}`);
      }

      const rebuiltLines: string[] = [];
      for (const row of rows) {
        const parsed = JSON.parse(row.payload_json) as { eventType?: string; createdUtc?: string; payload: unknown };
        rebuiltLines.push(
          canonicalJsonStringify({
            seq: row.seq,
            prevHash: row.prev_hash,
            entrySha256: row.entry_sha256,
            eventType: parsed.eventType,
            createdUtc: parsed.createdUtc,
            payload: parsed.payload
          })
        );
      }

      mkdirSync(dirname(this.jsonlPath), { recursive: true, mode: 0o700 });
      bestEffortChmod(dirname(this.jsonlPath), 0o700);
      const tmpPath = `${this.jsonlPath}.${process.pid}.${randomUUID().slice(0, 8)}.tmp`;
      const content = rebuiltLines.length > 0 ? `${rebuiltLines.join('\n')}\n` : '';
      try {
        const fd = openSync(tmpPath, 'wx', 0o600);
        try {
          writeFileSync(fd, content, 'utf8');
          fsyncSync(fd);
        } finally {
          closeSync(fd);
        }
        bestEffortChmod(tmpPath, 0o600);
        assertNotSymlinkPath(this.jsonlPath);
        renameSync(tmpPath, this.jsonlPath);
        bestEffortChmod(this.jsonlPath, 0o600);
        bestEffortFsyncDir(dirname(this.jsonlPath));
      } catch (err) {
        try {
          rmSync(tmpPath, { force: true });
        } catch {
          // Ignore cleanup error
        }
        throw err;
      }
      return rebuiltLines.length;
    } finally {
      this.releaseCrossProcessLocks(heldLocks);
    }
  }

  /** Closes the underlying SQLite connection cleanly. */
  close(): void {
    this.db.close();
  }
}
