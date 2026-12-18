import { formatDisplayPrice } from './market-data.js';
import type { FinalVerdict } from './types.js';

function fmt(n: number | null | undefined, digits = 2, suffix = ''): string {
  if (n === null || n === undefined || !Number.isFinite(n)) return 'n/a';
  return `${n.toFixed(digits)}${suffix}`;
}

function fmtPriceReport(n: number | null | undefined): string {
  return formatDisplayPrice(n, 'n/a');
}

function fmtUsd(n: number | null | undefined): string {
  if (n === null || n === undefined || !Number.isFinite(n)) return 'n/a';
  return `$${n.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

function cleanCell(s: string): string {
  return s.replace(/[\r\n|<>\`]+/g, ' ').replace(/\\/g, '\\\\').replace(/\[/g, '\\[').replace(/\]/g, '\\]').trim();
}

function cleanInline(s: string): string {
  return s.replace(/[\r\n<>\`]+/g, ' ').replace(/\\/g, '\\\\').replace(/\[/g, '\\[').replace(/\]/g, '\\]').trim();
}

/** Renders a concise, technical Markdown audit brief for a FinalVerdict. */
export function renderMarkdownReport(v: Omit<FinalVerdict, 'markdownReport'>): string {
  const fp = v.factpack;
  const ind = fp.indicators;
  const cal = fp.historicalCalibration;

  const lines: string[] = [
    `# slimquant Audit Brief — ${cleanCell(v.symbol)} (${v.verdict})`,
    '',
    `Generated: \`${v.createdUtc}\` | Audit ID: \`${v.id}\``,
    '',
    '## Summary',
    '',
    '| Field | Value |',
    '| --- | --- |',
    `| Symbol / Class | ${cleanCell(v.symbol)} (${cleanCell(fp.assetClass)}, x${ind.pointValue}) |`,
    `| Source / As Of | ${cleanCell(ind.source)} (\`${ind.asOfDate}\`, age ${fmt(ind.latestBarAgeDays, 2, 'd')}) |`,
    `| Verdict | **${v.verdict}** (${v.decision}) |`,
    `| Calibrated p(Win) / Raw | ${v.pWinCalibrated !== null && Number.isFinite(v.pWinCalibrated) ? `${(v.pWinCalibrated * 100).toFixed(1)}%` : 'n/a'} / ${v.pWinRaw !== null && Number.isFinite(v.pWinRaw) ? `${(v.pWinRaw * 100).toFixed(1)}%` : 'n/a'} |`,
    `| Expected Value (R) | ${fmt(v.expectedValueR, 3, 'R')} |`,
    `| Compact FactPack | ${fp.compactBytes} bytes (~${fp.compactEstimatedTokens} est. tokens) |`,
    `| FactPack SHA-256 | \`${fp.factpackSha256.slice(0, 16)}...\` |`,
    `| Reasoner | \`${v.proposal.mode}\` (\`${cleanCell(v.proposal.model)}\`) |`,
    `| LLM Token Usage | ${v.proposal.inputTokens} in / ${v.proposal.outputTokens} out (${fmt(v.proposal.estimatedCostUsd, 6, ' USD')}) |`,
    ''
  ];

  if (v.sizing && v.verdict !== 'NO-GO') {
    lines.push(
      '## Position Structure & Sizing',
      '',
      '| Parameter | Value |',
      '| --- | --- |',
      `| Planned Entry | ${fmtPriceReport(v.entry)} (${fmt(v.sizing.entryVsLastPct, 2, '% vs last')}) |`,
      `| Hard Stop | ${fmtPriceReport(v.stop)} (${fmt(v.sizing.stopInAtr, 2, ' ATR')}) |`,
      `| Primary Target 1 | ${fmtPriceReport(v.target1)} (R:R ${fmt(v.sizing.rewardRisk, 2)}) |`,
      `| Extended Target 2 (3R Ref) | ${fmtPriceReport(v.target2)} |`,
      `| Quantity / Multiplier | ${fmt(v.sizing.quantity, 4)}${fp.assetClass === 'FX_METAL' ? ' lots' : ''} (pointValue x${v.sizing.pointValue}) |`,
      `| Notional Exposure | ${fmtUsd(v.sizing.positionUsd)} (${fmt(v.sizing.positionPctCapital, 2, '% of equity')}) |`,
      `| Max Stop Risk | ${fmtUsd(v.sizing.riskUsd)} (${fmt(v.sizing.riskPctCapital, 2, '% equity')}, ${fmtUsd(v.sizing.riskPerContractUsd)} / unit) |`,
      `| Kelly Applied | ${fmt(v.sizing.kellyAppliedFraction * 100, 2, '%')} (full ${fmt(v.sizing.kellyFullFraction * 100, 2, '%')}, mult ${fmt(v.sizing.sizeMultiplierApplied, 2)}) |`,
      ''
    );
  }

  lines.push(
    '## Walk-Forward Backtest (Purged & Embargoed)',
    '',
    '| Strategy | Embargo | OOS Trades | Win Rate | Profit Factor | Sharpe | Max DD | Overfit Ratio | Signal |',
    '| --- | --- | --- | --- | --- | --- | --- | --- | --- |',
    ...fp.allStrategies.map(
      (s) =>
        `| ${s.strategy}${s.strategy === fp.bestStrategy.strategy ? ' *' : ''} | ${s.embargoBars} bars | ${s.oosTrades} | ${fmt(s.oosWinRate * 100, 1, '%')} | ${fmt(s.oosProfitFactor, 2)} | ${fmt(s.oosSharpe, 2)} | ${fmt(s.oosMaxDrawdownPct, 2, '%')} | ${fmt(s.overfitDecayRatio, 2)} | ${s.activeSignalNow} |`
    ),
    '',
    '## Analytical Synthesis',
    '',
    `- **Thesis**: ${cleanInline(v.proposal.thesis)}`,
    `- **Edge**: ${cleanInline(v.proposal.edge)}`,
    `- **Other Side**: ${cleanInline(v.proposal.otherSide)}`,
    `- **Invalidation**: ${cleanInline(v.proposal.invalidation)}`
  );

  if (v.allUnpaidRisks.length > 0) {
    lines.push(`- **Unpaid / Structural Risks (${v.allUnpaidRisks.length})**: ${v.allUnpaidRisks.map(cleanInline).join('; ')}`);
  }

  lines.push(
    '',
    '## Macro & Calibration State',
    '',
    ...(cal.ledgerChainValid
      ? []
      : ['> **WARNING: LEDGER INTEGRITY CHECK FAILED — FAIL-CLOSED TRADING HALT ACTIVE.**', '']),
    `- Upcoming Scheduled Macro Releases (72h window flagged): ${
      fp.macro.upcomingEvents.length > 0
        ? fp.macro.upcomingEvents.map((e) => `${cleanCell(e.name)} in ${fmt(e.hoursUntil, 1, 'h')}${e.withinHorizon ? ' [HIGH-RISK]' : ''}`).join('; ')
        : 'None within schedule horizon'
    }`,
    `- US/EU DST Mismatch Active: ${fp.macro.usEuDstMismatchActive}${fp.macro.dstNotice ? ` (${cleanInline(fp.macro.dstNotice)})` : ''}`,
    `- CME Maintenance Window Active: ${fp.macro.cmeMaintenanceActive}`,
    `- Historical Ledger: ${cal.totalVerdicts} recorded, ${cal.resolvedCount} resolved, ${cal.expiredCount} expired, Brier ${fmt(cal.brierScore, 4)}, bias ${fmt(cal.calibrationBias, 4)}, shrinkage ${fmt(cal.shrinkageFactor, 2)}, consecutive losses=${cal.consecutiveLosses}, today loss=${fmt(cal.todayRealizedLossPct, 2, '%')}${cal.todayFallbackLossR > 0 ? ` + ${fmt(cal.todayFallbackLossR, 2, 'R')} fallback` : ''} (${fmt(cal.todayRealizedLossR, 2, 'R')}), chain valid=${cal.ledgerChainValid}`,
    '',
    '## 20 Deterministic Risk Laws',
    '',
    '| # | Law | Status | Detail |',
    '| --- | --- | --- | --- |',
    ...v.laws.map((l, idx) => `| ${idx + 1} | ${l.name} | ${l.status} | ${cleanCell(l.reason)} |`),
    '',
    '---',
    'Non-advisory quantitative audit output. For research and paper validation only.',
    ''
  );

  return lines.join('\n');
}
