import { BANNED_ADVISORY_PHRASES } from './laws.js';
import { formatDisplayPrice } from './market-data.js';
import type { FinalVerdict } from './types.js';

function sanitizePineString(value: string): string {
  let clean = value.replace(/[\x00-\x1F\x7F\u2028\u2029"\\]+/g, ' ').trim();
  for (const phrase of BANNED_ADVISORY_PHRASES) {
    const pattern = new RegExp(`\\b${phrase.trim().replace(/\s+/g, '[-_\\s]+')}\\b`, 'gi');
    clean = clean.replace(pattern, 'REDACTED');
  }
  return clean;
}

function fmtPrice(val: number | null): string {
  return formatDisplayPrice(val, 'na');
}

/**
 * Generates a read-only TradingView Pine Script v6 overlay visualizing the audited
 * entry, stop, primary target1, and 3R reference target2 levels.
 */
export function generatePineScript(
  v: Pick<
    FinalVerdict,
    'symbol' | 'verdict' | 'decision' | 'entry' | 'stop' | 'target1' | 'target2' | 'pWinCalibrated' | 'expectedValueR' | 'sizing'
  >
): string {
  const sym = sanitizePineString(v.symbol);
  const verdict = sanitizePineString(v.verdict);
  const dir = sanitizePineString(v.decision);
  const active = v.verdict !== 'NO-GO' && v.entry !== null && v.stop !== null && v.target1 !== null;

  const entryVal = active ? fmtPrice(v.entry) : 'na';
  const stopVal = active ? fmtPrice(v.stop) : 'na';
  const tp1Val = active ? fmtPrice(v.target1) : 'na';
  const tp2Val = active ? fmtPrice(v.target2) : 'na';
  const pWinStr = v.pWinCalibrated !== null && Number.isFinite(v.pWinCalibrated) ? `${(v.pWinCalibrated * 100).toFixed(1)}%` : 'n/a';
  const evStr = v.expectedValueR !== null && Number.isFinite(v.expectedValueR) ? `${v.expectedValueR.toFixed(2)}R` : 'n/a';
  const rrStr = v.sizing && Number.isFinite(v.sizing.rewardRisk) ? `${v.sizing.rewardRisk.toFixed(2)}R` : 'n/a';
  const qtyStr = v.sizing && Number.isFinite(v.sizing.quantity) ? `${v.sizing.quantity.toFixed(4)}` : '0';

  const statusBg =
    v.verdict === 'GO' ? 'color.new(color.green, 65)' : v.verdict === 'GO SMALLER' ? 'color.new(color.orange, 65)' : 'color.new(color.red, 65)';
  const darkCellBg = 'color.new(color.black, 20)';

  return [
    '//@version=6',
    `indicator("slimquant | ${sym} | ${verdict}", overlay=true)`,
    '',
    `float entryPrice = ${entryVal}`,
    `float stopPrice  = ${stopVal}`,
    `float tp1Price   = ${tp1Val}`,
    `float tp2Price   = ${tp2Val}`,
    '',
    'pEntry = plot(entryPrice, title="Planned Entry", color=color.new(color.blue, 0), linewidth=2, style=plot.style_linebr)',
    'pStop  = plot(stopPrice,  title="Risk Stop",     color=color.new(color.red, 0),  linewidth=2, style=plot.style_linebr)',
    `pTp1   = plot(tp1Price,   title="Primary Target (${rrStr})", color=color.new(color.teal, 0), linewidth=2, style=plot.style_linebr)`,
    'pTp2   = plot(tp2Price,   title="Target 2 (3R Ref)", color=color.new(color.green, 25), linewidth=1, style=plot.style_linebr)',
    '',
    'fill(pEntry, pStop, color=color.new(color.red, 88), title="Risk Zone")',
    'fill(pEntry, pTp1,  color=color.new(color.teal, 88), title="Target Zone")',
    '',
    'var table sqTable = table.new(position.top_right, 2, 7, border_width=1)',
    'if barstate.islast',
    '    table.cell(sqTable, 0, 0, "slimquant", bgcolor=color.new(color.gray, 65), text_color=color.white)',
    `    table.cell(sqTable, 1, 0, "${sym}", bgcolor=color.new(color.gray, 65), text_color=color.white)`,
    `    table.cell(sqTable, 0, 1, "Verdict", bgcolor=${darkCellBg}, text_color=color.white)`,
    `    table.cell(sqTable, 1, 1, "${verdict} (${dir})", bgcolor=${statusBg}, text_color=color.white)`,
    `    table.cell(sqTable, 0, 2, "Calibrated pWin", bgcolor=${darkCellBg}, text_color=color.white)`,
    `    table.cell(sqTable, 1, 2, "${pWinStr}", bgcolor=${darkCellBg}, text_color=color.white)`,
    `    table.cell(sqTable, 0, 3, "Expected Value", bgcolor=${darkCellBg}, text_color=color.white)`,
    `    table.cell(sqTable, 1, 3, "${evStr}", bgcolor=${darkCellBg}, text_color=color.white)`,
    `    table.cell(sqTable, 0, 4, "Primary R:R", bgcolor=${darkCellBg}, text_color=color.white)`,
    `    table.cell(sqTable, 1, 4, "${rrStr}", bgcolor=${darkCellBg}, text_color=color.white)`,
    `    table.cell(sqTable, 0, 5, "Position Size", bgcolor=${darkCellBg}, text_color=color.white)`,
    `    table.cell(sqTable, 1, 5, "${qtyStr}", bgcolor=${darkCellBg}, text_color=color.white)`,
    `    table.cell(sqTable, 0, 6, "Notice", bgcolor=${darkCellBg}, text_color=color.white)`,
    `    table.cell(sqTable, 1, 6, "Research Only", bgcolor=${darkCellBg}, text_color=color.white)`,
    ''
  ].join('\n');
}
