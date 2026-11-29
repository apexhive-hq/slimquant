# Changelog

## 1.0.2 — 2026-11-29

- Added bundled offline bar fixtures (`examples/sample-bars.json`, `examples/watchlist-bars.json`) in the npm package (`"files"`).
- Updated `README.md` with `npx slimquant` / `npm install -g slimquant` quickstart commands, CI badge, and offline-first examples.
- Added `SECURITY.md` and synced `version.ts` fallback to `1.0.2`.

## 1.0.1 — 2026-11-29

- Hardened `score --resolve --bars-file` (requires symbol map; surfaces `fetchErrors` + non-zero exit) and `scan --bars-file` (no live fallback for missing symbols).
- Switched online LLM providers to strict opt-in (`SLIMQUANT_ALLOW_ONLINE_LLM=1`, `server.json` default `"0"`).
- Added MCP `bars` map input on `scan_watchlist` / `ledger_score` and exposed `fetchErrors` + `isError` on `ledger_score`.
- Rejected invalid calendar dates in `--bars-file` and removed `999%` placeholder text on `no trade` laws.

## 1.0.0 — 2026-11-29

- Initial public release: 20 deterministic fail-closed risk laws, purged & embargoed walk-forward backtester, Brier hash-chained SQLite/JSONL ledger, TradingView Pine Script v6 export, and stdio MCP server.
