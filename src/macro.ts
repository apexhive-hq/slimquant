import type { MacroCheckResult, MacroWindowNotice } from './types.js';

/**
 * Official Federal Reserve FOMC Day-2 decision dates (14:00 ET) and
 * BLS CPI / Employment Situation (NFP) release dates (08:30 ET) for 2026-2027.
 * Note: 2027 follows the Federal Reserve's revised tentative schedule
 * (Oct 26-27 strategy meeting, Nov 16-17 policy meeting, next Jan 25-26 2028).
 */
const OFFICIAL_FOMC_DATES = [
  '2026-01-28', '2026-03-18', '2026-04-29', '2026-06-17',
  '2026-07-29', '2026-09-16', '2026-10-28', '2026-12-09',
  '2027-01-27', '2027-03-17', '2027-04-28', '2027-06-09',
  '2027-07-28', '2027-09-15', '2027-10-27', '2027-11-17',
  '2028-01-26'
] as const;

const OFFICIAL_BLS_CPI_DATES = [
  '2026-01-13', '2026-02-13', '2026-03-11', '2026-04-10',
  '2026-05-12', '2026-06-10', '2026-07-14', '2026-08-12',
  '2026-09-11', '2026-10-14', '2026-11-10', '2026-12-10',
  '2027-01-13', '2027-02-11', '2027-03-10', '2027-04-13',
  '2027-05-12', '2027-06-10', '2027-07-14', '2027-08-11',
  '2027-09-14', '2027-10-14', '2027-11-10', '2027-12-10'
] as const;

const OFFICIAL_BLS_NFP_DATES = [
  '2026-01-09', '2026-02-11', '2026-03-06', '2026-04-03',
  '2026-05-08', '2026-06-05', '2026-07-02', '2026-08-07',
  '2026-09-04', '2026-10-02', '2026-11-06', '2026-12-04',
  '2027-01-08', '2027-02-05', '2027-03-05', '2027-04-02',
  '2027-05-07', '2027-06-04', '2027-07-02', '2027-08-06',
  '2027-09-03', '2027-10-08', '2027-11-05', '2027-12-03'
] as const;

function getTzLocalEpochMs(utcMs: number, timeZone: string): number {
  const fmt = new Intl.DateTimeFormat('en-US', {
    timeZone,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false
  });
  const parts = fmt.formatToParts(new Date(utcMs));
  const map = new Map(parts.map((p) => [p.type, p.value]));
  const year = Number(map.get('year') ?? '1970');
  const month = Number(map.get('month') ?? '1');
  const day = Number(map.get('day') ?? '1');
  const rawHour = Number(map.get('hour') ?? '0');
  const hour = rawHour === 24 ? 0 : rawHour;
  const minute = Number(map.get('minute') ?? '0');
  const second = Number(map.get('second') ?? '0');
  return Date.UTC(year, month - 1, day, hour, minute, second);
}

export function getTimeZoneOffsetMinutes(utcMs: number, timeZone: string): number {
  const localMs = getTzLocalEpochMs(utcMs, timeZone);
  return Math.round((localMs - Math.floor(utcMs / 1000) * 1000) / 60_000);
}

export function isUsEasternDstActive(year: number, month: number, day: number, hourEt: number, minuteEt: number): boolean {
  const marchFirstDow = new Date(Date.UTC(year, 2, 1)).getUTCDay();
  const secondSundayMarch = 8 + ((7 - marchFirstDow) % 7);
  const novFirstDow = new Date(Date.UTC(year, 10, 1)).getUTCDay();
  const firstSundayNov = 1 + ((7 - novFirstDow) % 7);

  const dstStartUtcMs = Date.UTC(year, 2, secondSundayMarch, 7, 0, 0);
  const dstEndUtcMs = Date.UTC(year, 10, firstSundayNov, 6, 0, 0);
  const probeEdtUtcMs = Date.UTC(year, month - 1, day, hourEt + 4, minuteEt, 0);
  const probeEstUtcMs = Date.UTC(year, month - 1, day, hourEt + 5, minuteEt, 0);
  return probeEstUtcMs >= dstStartUtcMs && probeEdtUtcMs < dstEndUtcMs;
}

export function easternTimeToUtcMs(dateStr: string, hourEt: number, minuteEt: number): number {
  const [y, m, d] = dateStr.split('-').map(Number);
  const offsetHours = isUsEasternDstActive(y, m, d, hourEt, minuteEt) ? 4 : 5;
  return Date.UTC(y, m - 1, d, hourEt + offsetHours, minuteEt, 0);
}

export function getNewYorkClock(utcMs: number): { weekday: string; hour: number; minute: number } {
  const parts = new Intl.DateTimeFormat('en-US', {
    timeZone: 'America/New_York',
    weekday: 'short',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false
  }).formatToParts(new Date(utcMs));
  const map = new Map(parts.map((p) => [p.type, p.value]));
  const rawHour = Number(map.get('hour') ?? '0');
  return {
    weekday: map.get('weekday') ?? 'Mon',
    hour: rawHour === 24 ? 0 : rawHour,
    minute: Number(map.get('minute') ?? '0')
  };
}

export function evaluateMacroEnvironment(rawNowUtcMs = Date.now(), rawHorizonDays = 14): MacroCheckResult {
  const nowUtcMs = Number.isFinite(rawNowUtcMs) && Math.abs(rawNowUtcMs) <= 8.64e15 ? rawNowUtcMs : Date.now();
  const horizonDays = Number.isFinite(rawHorizonDays) ? Math.max(0, rawHorizonDays) : 14;
  const nyOffset = getTimeZoneOffsetMinutes(nowUtcMs, 'America/New_York');
  const berlinOffset = getTimeZoneOffsetMinutes(nowUtcMs, 'Europe/Berlin');
  const diffHours = Math.round(((berlinOffset - nyOffset) / 60) * 10) / 10;
  const mismatch = Math.abs(diffHours - 6) > 0.05;

  const { weekday, hour } = getNewYorkClock(nowUtcMs);
  const cmeMaintenance =
    weekday === 'Sat' ||
    (weekday === 'Sun' && hour < 18) ||
    (weekday === 'Fri' && hour >= 17) ||
    hour === 17;

  const catalog: Array<{ id: string; name: string; cat: 'FOMC' | 'CPI' | 'NFP'; ms: number }> = [
    ...OFFICIAL_FOMC_DATES.map((d) => ({
      id: `fomc-${d}`,
      name: d === '2027-10-27' ? `Fed FOMC Strategy Meeting (${d})` : `Fed FOMC Rate Decision (${d})`,
      cat: 'FOMC' as const,
      ms: easternTimeToUtcMs(d, 14, 0)
    })),
    ...OFFICIAL_BLS_CPI_DATES.map((d) => ({
      id: `cpi-${d}`,
      name: `BLS CPI Release (${d})`,
      cat: 'CPI' as const,
      ms: easternTimeToUtcMs(d, 8, 30)
    })),
    ...OFFICIAL_BLS_NFP_DATES.map((d) => ({
      id: `nfp-${d}`,
      name: `BLS Nonfarm Payrolls (${d})`,
      cat: 'NFP' as const,
      ms: easternTimeToUtcMs(d, 8, 30)
    }))
  ];

  const maxHorizonHours = horizonDays * 24;
  const upcoming: MacroWindowNotice[] = [];
  const unpaidEvents: Array<{ name: string; hoursUntil: number }> = [];

  for (const ev of catalog) {
    const hoursUntil = Math.round(((ev.ms - nowUtcMs) / 3_600_000) * 10) / 10;
    if (hoursUntil >= -2 && hoursUntil <= 72) {
      unpaidEvents.push({ name: ev.name, hoursUntil });
    }
    if (hoursUntil >= -2 && hoursUntil <= maxHorizonHours) {
      upcoming.push({
        id: ev.id,
        name: ev.name,
        category: ev.cat,
        scheduledUtc: new Date(ev.ms).toISOString().replace('.000Z', 'Z'),
        hoursUntil,
        withinHorizon: hoursUntil >= -2 && hoursUntil <= 72
      });
    }
  }

  upcoming.sort((a, b) => a.hoursUntil - b.hoursUntil);
  unpaidEvents.sort((a, b) => a.hoursUntil - b.hoursUntil);
  const unpaidMacroRisks: string[] = [];
  for (const u of unpaidEvents) {
    const timeDesc = u.hoursUntil < 0 ? `${Math.abs(u.hoursUntil)}h ago` : `in ${u.hoursUntil}h`;
    unpaidMacroRisks.push(`${u.name} (${timeDesc})`);
  }

  const calendarStartMs = Date.UTC(2026, 0, 1, 0, 0, 0);
  const calendarHorizonEndMs = Date.UTC(2027, 11, 31, 23, 59, 59);
  const checkSpanMs = 72 * 3_600_000;
  if (nowUtcMs < calendarStartMs || nowUtcMs + checkSpanMs > calendarHorizonEndMs) {
    unpaidMacroRisks.push('Built-in macro schedule covers 2026-2027 only; verify external FOMC/CPI/NFP dates.');
  }

  return {
    checkedUtc: new Date(nowUtcMs).toISOString().replace('.000Z', 'Z'),
    usEuDstMismatchActive: mismatch,
    dstNotice: mismatch
      ? `US/EU DST offset mismatch active (NY-Berlin ${diffHours}h instead of 6h).`
      : null,
    cmeMaintenanceActive: cmeMaintenance,
    upcomingEvents: upcoming.slice(0, 6),
    unpaidMacroRisks
  };
}
