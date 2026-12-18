interface SecretPattern {
  name: string;
  regex: RegExp;
  replacement: string | ((...args: string[]) => string);
}

/** Linear O(N) PEM private key block redactor immune to quadratic backtracking on unclosed headers. */
function redactPemPrivateKeys(input: string): string {
  const beginPrefix = '-----begin ';
  const endMarker = '-----end ';
  // Preserve 1:1 string length across Unicode characters such as Turkish dotted İ -> i\u0307
  const lower = input.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32));
  let cursor = 0;
  let out = '';

  while (cursor < input.length) {
    const beginIdx = lower.indexOf(beginPrefix, cursor);
    if (beginIdx === -1) {
      out += input.slice(cursor);
      break;
    }
    const labelStart = beginIdx + beginPrefix.length;
    const headerClose = input.indexOf('-----', labelStart);
    if (headerClose === -1 || headerClose - labelStart > 64) {
      out += input.slice(cursor, labelStart);
      cursor = labelStart;
      continue;
    }
    const label = input.slice(labelStart, headerClose).toUpperCase();
    if (!/^[A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?$/.test(label)) {
      out += input.slice(cursor, headerClose);
      cursor = headerClose;
      continue;
    }

    let searchEnd = headerClose + 5;
    let matchedEnd = -1;
    while (searchEnd < input.length) {
      const endIdx = lower.indexOf(endMarker, searchEnd);
      if (endIdx === -1) break;
      const footerLabelStart = endIdx + endMarker.length;
      const footerClose = input.indexOf('-----', footerLabelStart);
      if (footerClose === -1 || footerClose - footerLabelStart > 64) {
        searchEnd = footerLabelStart;
        continue;
      }
      const footerLabel = input.slice(footerLabelStart, footerClose).toUpperCase();
      if (/^[A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?$/.test(footerLabel)) {
        matchedEnd = footerClose + 5;
        break;
      }
      searchEnd = footerClose;
    }

    if (matchedEnd === -1) {
      // Fail-closed redaction on truncated PEM/PGP private key blocks in O(N)
      out += input.slice(cursor, beginIdx);
      out += '[REDACTED:PRIVATE_KEY_TRUNCATED]';
      break;
    }

    out += input.slice(cursor, beginIdx);
    out += '[REDACTED:PRIVATE_KEY]';
    cursor = matchedEnd;
  }

  return out;
}

const SECRET_PATTERNS: SecretPattern[] = [
  {
    name: 'aws_access_key',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    replacement: '[REDACTED:AWS_KEY]'
  },
  {
    name: 'github_pat_fine',
    regex: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
    replacement: '[REDACTED:GITHUB_PAT]'
  },
  {
    name: 'github_token',
    regex: /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/g,
    replacement: '[REDACTED:GITHUB_TOKEN]'
  },
  {
    name: 'npm_token',
    regex: /\bnpm_[A-Za-z0-9]{20,}\b/g,
    replacement: '[REDACTED:NPM_TOKEN]'
  },
  {
    name: 'google_api_key',
    regex: /\bAIza[0-9A-Za-z_-]{25,45}\b/g,
    replacement: '[REDACTED:GCP_API_KEY]'
  },
  {
    name: 'openai_anthropic_key',
    regex: /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b/g,
    replacement: '[REDACTED:API_KEY]'
  },
  {
    name: 'aws_secret_key',
    regex: /(["']?\baws[-_]?secret[-_]?access[-_]?key\b["']?\s*[:=]\s*["']?)[A-Za-z0-9/+=]{30,}(["']?)/gi,
    replacement: '$1[REDACTED:AWS_SECRET]$2'
  },
  {
    name: 'stripe_key',
    regex: /\b[sr]k_(?:live|test)_[0-9A-Za-z]{16,}\b/g,
    replacement: '[REDACTED:STRIPE_KEY]'
  },
  {
    name: 'slack_token',
    regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g,
    replacement: '[REDACTED:SLACK_TOKEN]'
  },
  {
    name: 'gitlab_pat',
    regex: /\bglpat-[0-9A-Za-z_-]{16,}\b/g,
    replacement: '[REDACTED:GITLAB_PAT]'
  },
  {
    name: 'hf_token',
    regex: /\bhf_[0-9A-Za-z]{20,}\b/g,
    replacement: '[REDACTED:HF_TOKEN]'
  },
  {
    name: 'alpaca_key',
    regex: /\b(?:PK|AK)(?=[A-Z0-9]*\d)[A-Z0-9]{18,}\b/g,
    replacement: '[REDACTED:BROKER_KEY]'
  },
  {
    name: 'assigned_secret_value',
    regex: /(?<![A-Za-z0-9_-])((?:\\?["'])?(?:[a-z0-9]{1,24}[-_]){0,8}(?:db|jwt|redis|mongo|pg|mysql|auth|api|client|binance|alpaca|webhook|signing|session|app)?(?:api[-_]?key|api[-_]?secret|api[-_]?token|secret[-_]?key|secret[-_]?token|auth[-_]?token|bearer[-_]?token|refresh[-_]?token|csrf[-_]?token|session[-_]?token|binance[-_]?secret|alpaca[-_]?secret|client[-_]?secret|signing[-_]?secret|webhook[-_]?secret|access[-_]?token|access[-_]?key|gemini[-_]?api[-_]?key|openai[-_]?api[-_]?key|anthropic[-_]?api[-_]?key|x-api-key|x-goog-api-key|apca-api-secret-key|database[-_]?url|private[-_]?key|password|passwd|secret|token)\b(?:\\?["'])?\s*[:=]\s*)(?!\[REDACTED:)(?:\\"([^"\\\r\n]{8,})\\"|"((?:\\.|[^"\\\r\n]){8,})"|'((?:\\.|[^'\\\r\n]){8,})'|([^\s"',;&\\]{8,}))/gi,
    replacement: (_full: string, prefix: string, escDq?: string, dq?: string, sq?: string) => {
      if (escDq !== undefined) return `${prefix}\\"[REDACTED:SECRET]\\"`;
      if (dq !== undefined) return `${prefix}"[REDACTED:SECRET]"`;
      if (sq !== undefined) return `${prefix}'[REDACTED:SECRET]'`;
      return `${prefix}[REDACTED:SECRET]`;
    }
  },
  {
    name: 'jwt_token',
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    replacement: '[REDACTED:JWT]'
  },
  {
    name: 'structured_auth_header_escaped_dq',
    regex: /\b(Authorization\\?["']?\s*[:=]\s*\\"\s*(?:AWS4-HMAC-SHA256|Digest|OAuth)\s+)(?:\\\\|\\(?!")|[^"\\\r\n])+/gi,
    replacement: '$1[REDACTED:AUTH_HEADER]'
  },
  {
    name: 'structured_auth_header_dq',
    regex: /\b(Authorization["']?\s*[:=]\s*"\s*(?:AWS4-HMAC-SHA256|Digest|OAuth)\s+)(?:\\.|[^"\\\r\n])+/gi,
    replacement: '$1[REDACTED:AUTH_HEADER]'
  },
  {
    name: 'structured_auth_header_sq',
    regex: /\b(Authorization["']?\s*[:=]\s*'\s*(?:AWS4-HMAC-SHA256|Digest|OAuth)\s+)(?:\\.|[^'\\\r\n])+/gi,
    replacement: '$1[REDACTED:AUTH_HEADER]'
  },
  {
    name: 'structured_auth_header_raw',
    regex: /\b(Authorization\s*[:=]\s*(?!["'\\])(?:AWS4-HMAC-SHA256|Digest|OAuth)\s+)[^\r\n]+/gi,
    replacement: '$1[REDACTED:AUTH_HEADER]'
  },
  {
    name: 'auth_header_credentials',
    regex: /(\bAuthorization\\?["']?\s*[:=]\s*(?:\\?["'])?\s*(?:Bearer|Basic|Token|ApiKey|Bot)\s+)[A-Za-z0-9._~+/=:-]{12,}/gi,
    replacement: '$1[REDACTED:AUTH_TOKEN]'
  },
  {
    name: 'bearer_or_api_token',
    regex: /\b(Bearer|Token|ApiKey)\s+(?=[A-Za-z0-9._~+/-]*[A-Z0-9_+/=])[A-Za-z0-9._~+/-]{20,}=*/g,
    replacement: '$1 [REDACTED:BEARER_TOKEN]'
  },
  {
    name: 'standalone_basic_auth',
    regex: /\b(Basic)\s+(?=[A-Za-z0-9+/=]*[0-9+/=])[A-Za-z0-9+/=]{16,}/g,
    replacement: '$1 [REDACTED:AUTH_TOKEN]'
  },
  {
    name: 'cookie_header_secrets',
    regex: /(?<![A-Za-z0-9_-])(["']?\b(?:Cookie|Set-Cookie)\b["']?\s*:\s*)(?:"((?:\\.|[^"\\\r\n])+)"|'((?:\\.|[^'\\\r\n])+)'|([^\r\n]+))/gi,
    replacement: (_full: string, prefix: string, quotedRest?: string, singleRest?: string, plainRest?: string) => {
      const rest = quotedRest ?? singleRest ?? plainRest ?? '';
      const cleaned = rest
        .split(';')
        .map((part) => {
          const eq = part.indexOf('=');
          if (eq === -1) return part;
          const k = part.slice(0, eq).trim();
          const v = part.slice(eq + 1).trim();
          if (v.length >= 6 && /(?:session|sid|xsrf|token|auth|jwt|secret|key|csrf|passwd|password)/i.test(k)) {
            return `${part.slice(0, eq + 1)}[REDACTED:COOKIE]`;
          }
          return part;
        })
        .join(';');
      if (quotedRest !== undefined) return `${prefix}"${cleaned}"`;
      if (singleRest !== undefined) return `${prefix}'${cleaned}'`;
      return `${prefix}${cleaned}`;
    }
  },
  {
    name: 'url_credentials',
    regex: /\b((?:https?|wss?|s?ftp|ssh|git|postgres(?:ql)?|mysql|redis|rediss|mongodb(?:\+srv)?|amqp|amqps):\/\/[^:\s/@"'?#]*:)(?!\[REDACTED:)[^/\s"'?#]+(@)/gi,
    replacement: '$1[REDACTED:PASSWORD]$2'
  },
  {
    name: 'url_single_token',
    regex: /\b((?:https?|wss?|s?ftp|git|ssh|postgres(?:ql)?|mysql|redis|rediss|mongodb(?:\+srv)?|amqp|amqps):\/\/)(?!\[REDACTED:)(?:[A-Za-z0-9._~-]{16,}|(?:gh[pousr]|github_pat|glpat|hf|npm|sk|pk|ak|AIza)[A-Za-z0-9._~-]{6,})(@)/gi,
    replacement: '$1[REDACTED:TOKEN]$2'
  }
];

const SENSITIVE_KEY_RE =
  /^(?:password|passwd|pwd|secret|secret[-_]?key|secret[-_]?token|client[-_]?secret|api[-_]?key|api[-_]?secret|api[-_]?token|x[-_]?api[-_]?key|x[-_]?goog[-_]?api[-_]?key|apca[-_]?api[-_]?secret[-_]?key|binance[-_]?secret|alpaca[-_]?secret|webhook[-_]?secret|signing[-_]?secret|database[-_]?url|token|access[-_]?token|access[-_]?key|refresh[-_]?token|id[-_]?token|auth[-_]?token|bearer[-_]?token|csrf[-_]?token|session[-_]?token|private[-_]?key|authorization|proxy[-_]?authorization|cookie|set[-_]?cookie)$/i;

/** Recursively redacts secrets across strings, arrays, Errors, Dates, Maps, Sets, and plain objects prior to serialization. */
export function redactSecretsDeep<T>(value: T, seen = new WeakSet<object>(), depth = 0): T {
  if (typeof value === 'string') {
    return redactSecretsString(value) as T;
  }
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (depth > 32) {
    return '[MaxDepth]' as T;
  }
  if (value instanceof Date) {
    return new Date(value.getTime()) as T;
  }
  if (value instanceof RegExp) {
    return new RegExp(value.source, value.flags) as T;
  }
  if (value instanceof Uint8Array) {
    return value;
  }
  if (seen.has(value)) {
    return '[Circular]' as T;
  }
  seen.add(value);
  try {
    if (value instanceof Error) {
      return {
        name: value.name,
        message: redactSecretsString(value.message),
        ...(value.stack ? { stack: redactSecretsString(value.stack) } : {})
      } as T;
    }
    if (Array.isArray(value)) {
      return value.map((item) => redactSecretsDeep(item, seen, depth + 1)) as T;
    }
    if (value instanceof Set) {
      return Array.from(value, (item) => redactSecretsDeep(item, seen, depth + 1)) as T;
    }
    const entries = value instanceof Map ? Array.from(value.entries()) : Object.entries(value as Record<string, unknown>);
    const out: Record<string, unknown> = {};
    for (const [rawKey, v] of entries) {
      const k = String(rawKey);
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') {
        continue;
      }
      if (v !== undefined) {
        if (SENSITIVE_KEY_RE.test(k)) {
          if (typeof v === 'string' || v instanceof Uint8Array) {
            out[k] = '[REDACTED:SECRET_FIELD]';
          } else if (Array.isArray(v)) {
            out[k] = v.map((el) =>
              typeof el === 'string' || el instanceof Uint8Array
                ? '[REDACTED:SECRET_FIELD]'
                : redactSecretsDeep(el, seen, depth + 1)
            );
          } else {
            out[k] = redactSecretsDeep(v, seen, depth + 1);
          }
        } else {
          out[k] = redactSecretsDeep(v, seen, depth + 1);
        }
      }
    }
    return out as T;
  } finally {
    seen.delete(value);
  }
}

/** Redacts common API keys, credentials, private key blocks, and Bearer/JWT tokens from text. */
export function redactSecretsString(input: string): string {
  let out = redactPemPrivateKeys(input);
  for (const pat of SECRET_PATTERNS) {
    out =
      typeof pat.replacement === 'function'
        ? out.replace(pat.regex, pat.replacement)
        : out.replace(pat.regex, pat.replacement);
  }
  return out;
}
