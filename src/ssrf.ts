import { lookup as dnsLookup } from 'node:dns/promises';
import https from 'node:https';
import { isIP } from 'node:net';

export type LookupFn = (hostname: string, options: { all: true }) => Promise<Array<{ address: string; family: number }>>;

const BLOCKED_HOSTS = new Set([
  'localhost',
  '0.0.0.0',
  '::',
  '[::]',
  '::1',
  '[::1]',
  'metadata.google.internal'
]);

function parseIpv4(raw: string): [number, number, number, number] | null {
  const m = /^(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})$/.exec(raw);
  if (!m) return null;
  const nums = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])] as const;
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return [nums[0], nums[1], nums[2], nums[3]];
}

function isObfuscatedNumericIpv4Host(clean: string): boolean {
  if (/^(?:\d+|0x[0-9a-f]+)$/i.test(clean)) return true;
  if (/^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){1,3}$/i.test(clean)) return true;
  return false;
}

function isPrivateIpv4([a, b, c]: [number, number, number, number]): boolean {
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
  if (a === 192 && b === 88 && c === 99) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;
  return false;
}

function parseIpv6Groups(raw: string): number[] | null {
  let working = raw.split('%')[0]?.toLowerCase() ?? '';
  if (!working) return null;
  const lastColon = working.lastIndexOf(':');
  if (lastColon !== -1 && working.slice(lastColon + 1).includes('.')) {
    const v4 = parseIpv4(working.slice(lastColon + 1));
    if (!v4) return null;
    working = `${working.slice(0, lastColon)}:${((v4[0] << 8) | v4[1]).toString(16)}:${((v4[2] << 8) | v4[3]).toString(16)}`;
  }
  const dbl = working.indexOf('::');
  if (dbl !== -1) {
    if (working.indexOf('::', dbl + 2) !== -1) return null;
    const left = working.slice(0, dbl) ? working.slice(0, dbl).split(':') : [];
    const right = working.slice(dbl + 2) ? working.slice(dbl + 2).split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    const expanded = [...left, ...Array<string>(missing).fill('0'), ...right];
    const nums = expanded.map((h) => (/^[0-9a-f]{1,4}$/.test(h) ? Number.parseInt(h, 16) : Number.NaN));
    return nums.some((n) => !Number.isInteger(n)) ? null : nums;
  }
  const parts = working.split(':');
  if (parts.length !== 8) return null;
  const nums = parts.map((h) => (/^[0-9a-f]{1,4}$/.test(h) ? Number.parseInt(h, 16) : Number.NaN));
  return nums.some((n) => !Number.isInteger(n)) ? null : nums;
}

export function isPrivateOrReservedIp(hostOrIp: string): boolean {
  const clean = hostOrIp.replace(/^\[|\]$/g, '').split('%')[0]!.trim().replace(/\.+$/, '').toLowerCase();
  if (!clean) return true;
  const v4 = parseIpv4(clean);
  if (v4) return isPrivateIpv4(v4);
  if (isObfuscatedNumericIpv4Host(clean)) return true;

  if (isIP(clean) === 6 || clean.includes(':')) {
    const g = parseIpv6Groups(clean);
    if (!g) return true;
    const firstFiveZero = g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0;
    if (firstFiveZero && g[5] === 0 && g[6] === 0 && (g[7] === 0 || g[7] === 1)) return true; // :: and ::1
    if (firstFiveZero && (g[5] === 0 || g[5] === 0xffff) && g[6] !== undefined && g[7] !== undefined) {
      if (isPrivateIpv4([(g[6] >> 8) & 0xff, g[6] & 0xff, (g[7] >> 8) & 0xff, g[7] & 0xff])) return true; // ::ffff:/96 & ::/96
    }
    if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0xffff && g[5] === 0) {
      return true; // IPv4-translated SIIT ::ffff:0:0:0/96 (RFC 2765)
    }
    if (g[0] === 0x0064 && g[1] === 0xff9b && g[2] === 1) {
      return true; // Local-use NAT64 64:ff9b:1::/48 (RFC 8215)
    }
    if (g[0] === 0x0064 && g[1] === 0xff9b && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) {
      if (isPrivateIpv4([(g[6] >> 8) & 0xff, g[6] & 0xff, (g[7] >> 8) & 0xff, g[7] & 0xff])) return true; // Well-known NAT64 64:ff9b::/96
    }
    if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return true; // Discard-Only 100::/64
    if (g[0] === 0x2001 && g[1] === 0x0002 && g[2] === 0x0000) return true; // Benchmarking 2001:2::/48
    if (g[0] === 0x2001 && (g[1]! & 0xfff0) === 0x0010) return true; // ORCHID 2001:10::/28
    if (g[0] === 0x2001 && (g[1]! & 0xfff0) === 0x0020) return true; // ORCHIDv2 2001:20::/28
    if (g[0] === 0x2001 && g[1] === 0x0db8) return true; // Documentation 2001:db8::/32
    if (g[0] === 0x2001 && g[1] === 0x0000) return true; // Teredo 2001::/32
    if (g[0] === 0x2002) return true; // 6to4 2002::/16
    if (g[0] === 0x3fff && (g[1]! & 0xf000) === 0x0000) return true; // Documentation 3fff::/20 (RFC 9637)
    if ((g[0] & 0xfe00) === 0xfc00) return true; // ULA fc00::/7
    if ((g[0] & 0xffc0) === 0xfe80) return true; // Link-local fe80::/10
    if ((g[0] & 0xffc0) === 0xfec0) return true; // Deprecated site-local fec0::/10
    if ((g[0] & 0xff00) === 0xff00) return true; // Multicast ff00::/8
    return false;
  }
  return false;
}

interface ResolvedAddress {
  address: string;
  family: number;
}

interface ValidatedHttpsTarget {
  url: URL;
  pinnedAddresses?: ResolvedAddress[];
}

const UNPROXIED_HTTPS_AGENT = new https.Agent({ keepAlive: false });

async function resolveValidatedPublicHttps(
  rawUrl: string,
  lookup: LookupFn = dnsLookup as unknown as LookupFn
): Promise<ValidatedHttpsTarget> {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new Error('Malformed URL rejected');
  }
  if (url.protocol !== 'https:') {
    throw new Error(`Unsupported protocol ${url.protocol}: only https: is allowed`);
  }
  if (url.username || url.password) {
    throw new Error('URL embedded credentials are forbidden');
  }
  const host = url.hostname.replace(/\.+$/, '').toLowerCase();
  if (!host || BLOCKED_HOSTS.has(host) || host.endsWith('.local') || host.endsWith('.internal') || host.endsWith('.localhost')) {
    throw new Error(`Blocked restricted host: ${host}`);
  }
  if (isPrivateOrReservedIp(host)) {
    throw new Error(`Blocked private or loopback IP literal: ${host}`);
  }
  const cleanHost = host.replace(/^\[|\]$/g, '');
  if (!isIP(cleanHost)) {
    const records = await lookup(host, { all: true });
    if (!records || records.length === 0) {
      throw new Error(`DNS lookup returned no addresses for ${host}`);
    }
    for (const rec of records) {
      if (isPrivateOrReservedIp(rec.address)) {
        throw new Error(`Blocked SSRF private DNS resolution (${rec.address}) for ${host}`);
      }
    }
    return {
      url,
      pinnedAddresses: records.map((r) => ({ address: r.address, family: r.family }))
    };
  }
  return {
    url,
    pinnedAddresses: [{ address: cleanHost, family: isIP(cleanHost) }]
  };
}

/** Pre-flight DNS and URL validation rejecting non-HTTPS protocols, credentials, and private/reserved IPs. */
export async function assertSafePublicHttpsUrl(
  rawUrl: string,
  lookup: LookupFn = dnsLookup as unknown as LookupFn
): Promise<URL> {
  const validated = await resolveValidatedPublicHttps(rawUrl, lookup);
  return validated.url;
}

export interface SafeFetchOptions {
  method?: 'GET' | 'POST';
  headers?: Record<string, string>;
  body?: string;
  timeoutMs?: number;
  maxBytes?: number;
  /** @internal For test injection only; omits node:https IP pinning and unproxied agent isolation. */
  fetchImpl?: typeof fetch;
  lookupFn?: LookupFn;
}

function sanitizeOutgoingHeaders(
  rawHeaders: Record<string, string> | undefined,
  contentLengthBytes?: number
): Record<string, string> {
  const out: Record<string, string> = { 'accept-encoding': 'identity' };
  const lowerToKey = new Map<string, string>([['accept-encoding', 'accept-encoding']]);
  if (rawHeaders) {
    for (const [key, value] of Object.entries(rawHeaders)) {
      const low = key.toLowerCase();
      if (low === 'host' || low === 'accept-encoding' || low === 'content-length' || low === 'transfer-encoding' || low === 'connection') {
        continue;
      }
      const existing = lowerToKey.get(low);
      if (existing !== undefined) delete out[existing];
      lowerToKey.set(low, key);
      out[key] = value;
    }
  }
  if (contentLengthBytes !== undefined) {
    out['Content-Length'] = String(contentLengthBytes);
  }
  return out;
}

export interface SafeFetchResult {
  ok: boolean;
  status: number;
  text: string;
}

/**
 * Executes an HTTPS request guarded against SSRF, DNS rebinding (TOCTOU via pinned resolved IP),
 * proxy env hijacking, HTTP redirects, oversized payloads, and hanging sockets.
 */
export async function safeFetchHttps(rawUrl: string, opts: SafeFetchOptions = {}): Promise<SafeFetchResult> {
  const timeoutMs = opts.timeoutMs ?? 15_000;
  const maxBytes = opts.maxBytes ?? 262_144;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new Error(`Invalid timeoutMs (${timeoutMs}): must be a finite positive number.`);
  }
  if (!Number.isFinite(maxBytes) || maxBytes <= 0) {
    throw new Error(`Invalid maxBytes (${maxBytes}): must be a finite positive number.`);
  }
  const startedMs = Date.now();
  let lookupTimer: ReturnType<typeof setTimeout> | undefined;
  let target: ValidatedHttpsTarget;
  // Test hook: when fetchImpl is injected without an explicit lookupFn, validate URL/host/IP literals without calling live OS DNS
  const lookupForValidation: LookupFn | undefined =
    opts.lookupFn ??
    (opts.fetchImpl
      ? async (hostname: string) => {
          if (isPrivateOrReservedIp(hostname)) {
            throw new Error(`Blocked private or loopback IP literal: ${hostname}`);
          }
          return [{ address: '13.35.10.20', family: 4 }];
        }
      : undefined);
  const validatedPromise = resolveValidatedPublicHttps(rawUrl, lookupForValidation);
  // Prevent unhandled rejection if lookupTimer expires before DNS promise settles
  validatedPromise.catch(() => {});
  try {
    target = await Promise.race([
      validatedPromise,
      new Promise<never>((_resolve, reject) => {
        lookupTimer = setTimeout(() => reject(new Error(`HTTPS lookup timed out after ${timeoutMs}ms`)), timeoutMs);
        if (typeof lookupTimer.unref === 'function') lookupTimer.unref();
      })
    ]);
  } finally {
    if (lookupTimer) clearTimeout(lookupTimer);
  }
  const remainingMs = Math.max(100, timeoutMs - (Date.now() - startedMs));

  if (opts.fetchImpl) {
    const res = await opts.fetchImpl(target.url.toString(), {
      method: opts.method ?? 'GET',
      headers: sanitizeOutgoingHeaders(opts.headers),
      body: opts.body,
      signal: AbortSignal.timeout(remainingMs),
      redirect: 'error'
    });
    if (res.status >= 300 && res.status < 400) {
      await res.body?.cancel().catch(() => {});
      throw new Error(`HTTPS redirect (${res.status}) blocked for security`);
    }
    const text = await readBoundedBodyText(res, maxBytes);
    return { ok: res.ok, status: res.status, text };
  }

  return new Promise<SafeFetchResult>((resolvePromise, rejectPromise) => {
    const bodyBuf = opts.body !== undefined ? Buffer.from(opts.body, 'utf8') : undefined;
    const reqHeaders = sanitizeOutgoingHeaders(opts.headers, bodyBuf?.byteLength);
    const pinned = target.pinnedAddresses ?? [];
    const reqHost = target.url.hostname.replace(/^\[|\]$/g, '').replace(/\.+$/, '');
    let settled = false;
    let wallTimer: ReturnType<typeof setTimeout> | undefined;

    const finishErr = (err: Error) => {
      if (settled) return;
      settled = true;
      if (wallTimer) clearTimeout(wallTimer);
      rejectPromise(err);
    };

    const req = https.request(
      {
        agent: UNPROXIED_HTTPS_AGENT,
        hostname: reqHost,
        servername: isIP(reqHost) ? undefined : reqHost,
        port: target.url.port ? Number(target.url.port) : 443,
        path: `${target.url.pathname}${target.url.search}`,
        method: opts.method ?? 'GET',
        headers: reqHeaders,
        timeout: remainingMs,
        autoSelectFamily: true,
        lookup:
          pinned.length > 0
            ? (_host, lookupOpts, cb) => {
                if ((lookupOpts as { all?: boolean } | undefined)?.all) {
                  cb(null, pinned);
                } else {
                  const preferV4 = pinned.find((p) => p.family === 4) ?? pinned[0]!;
                  cb(null, preferV4.address, preferV4.family);
                }
              }
            : undefined
      } as https.RequestOptions & { autoSelectFamily?: boolean },
      (res) => {
        const status = res.statusCode ?? 0;
        if (status >= 300 && status < 400) {
          res.destroy();
          req.destroy();
          finishErr(new Error(`HTTPS redirect (${status}) blocked for security`));
          return;
        }
        const lenHdr = res.headers['content-length'];
        if (lenHdr && Number(lenHdr) > maxBytes) {
          res.destroy();
          req.destroy();
          finishErr(new Error(`Response exceeded ${maxBytes} byte cap`));
          return;
        }
        const chunks: Buffer[] = [];
        let total = 0;
        res.on('data', (chunk: Buffer) => {
          if (settled) return;
          total += chunk.byteLength;
          if (total > maxBytes) {
            res.destroy();
            req.destroy();
            finishErr(new Error(`Streaming response exceeded ${maxBytes} byte cap`));
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          if (settled) return;
          settled = true;
          if (wallTimer) clearTimeout(wallTimer);
          resolvePromise({
            ok: status >= 200 && status < 300,
            status,
            text: Buffer.concat(chunks, total).toString('utf8')
          });
        });
        res.on('close', () => {
          if (!settled && !res.complete) {
            finishErr(new Error('HTTPS response stream terminated prematurely before completion'));
          }
        });
        res.on('error', (err) => {
          req.destroy(err);
          finishErr(err);
        });
      }
    );

    wallTimer = setTimeout(() => {
      const err = new Error(`HTTPS wall-clock deadline exceeded after ${timeoutMs}ms`);
      req.destroy(err);
      finishErr(err);
    }, remainingMs);
    if (typeof wallTimer.unref === 'function') wallTimer.unref();

    req.on('timeout', () => {
      const err = new Error(`HTTPS request timed out after ${remainingMs}ms`);
      req.destroy(err);
      finishErr(err);
    });
    req.on('error', (err) => finishErr(err));
    if (bodyBuf !== undefined) {
      req.write(bodyBuf);
    }
    req.end();
  });
}

export async function readBoundedBodyText(res: Response, maxBytes = 262_144): Promise<string> {
  const lenHdr = res.headers.get('content-length');
  if (lenHdr && Number(lenHdr) > maxBytes) {
    await res.body?.cancel().catch(() => {});
    throw new Error(`Response exceeded ${maxBytes} byte cap`);
  }
  if (!res.body) return '';
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          throw new Error(`Streaming response exceeded ${maxBytes} byte cap`);
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return new TextDecoder('utf-8', { fatal: false }).decode(merged);
}
