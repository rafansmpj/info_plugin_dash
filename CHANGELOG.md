# Tenable Info Plugins Action Dashboard — Changelog & Release Tracker

All notable changes to the `tenable-info-plugins-dashboard` skill. Format: [Keep a Changelog](https://keepachangelog.com),
versioning: [SemVer](https://semver.org).

- **MAJOR** — breaks the `info_findings.json` / `run_history.json` / `mcp_data.json` contract, or old dashboards can no longer load collector files
- **MINOR** — new use cases, plugins, views, export options or collection steps; old files still load
- **PATCH** — wording, layout/CSS fixes, bug fixes, verdict rule tuning, description tuning

Two versions are tracked independently:
- **Skill version** — `VERSION`, `SKILL.md` frontmatter `metadata.version`, `listing.yaml` `version`
- **Collector version** — `VERSION` in `scripts/collect_info_findings.py` (the script the customer runs; it is
  written to every `run_history.json` entry, so a run can be traced to the collector that made it)

Use `python scripts/bump_version.py <major|minor|patch> "summary"` to bump the three skill files and open a new entry.
The plugin list in `scripts/collect_info_findings.py` (`DASHBOARD_PLUGINS`) must stay identical to
`references/catalog.json`; `build_dashboard.py` refuses to build if they differ.

## Release history

| Version | Date | Collector | Status | Summary |
|---------|------|-----------|--------|---------|
| 1.0.0 | 2026-12-20 | 3.2 | Released | Initial release: 200 Info plugins in 10 use cases and 8 teams, ACR-scoped, MCP + collector, run history, live Refresh, CSV export |

---

## [Unreleased]

### Added
### Changed
### Fixed
- `collect_info_findings.py` header comment said "version 3.0"; it now matches `VERSION = "3.2"`.

---

## [1.0.0] — 2026-12-20

### Added
- Standalone dashboard (`assets/dashboard_template.html`), dark Tenable design system, EN/PT toggle: pick a team, a
  use case and a plugin to see each in-scope asset's output as a verdict (Action needed / Review / OK / Context),
  the key facts, why it matters and the next step.
- `references/catalog.json`: 200 Informational plugins mapped to 10 use cases (asset discovery, network exposure,
  crypto/TLS/SSH, scan health and credential coverage, software/patch, identity and privilege, hardening, threat
  hunting/DFIR, web server surface, OT/ICS) and 8 owner teams.
- ACR scope asked on every run (Step 0 also asks language and new vs. refresh before any tool call).
- MCP collection (`scripts/parse_mcp_outputs.py`): exact list of assets with ACR >= N from Tenable One,
  tenant-wide Info counts for the top 200 plugins, output samples for 33 key plugins kept only for in-scope assets.
  Plugin 63620 (Windows product keys) is never pulled.
- Customer-side collector (`scripts/collect_info_findings.py`, version 3.2): assets export -> ACR filter ->
  Info export limited to the 200 dashboard plugins, full plugin output, port, OS, ACR, AES and tags. Keys in
  `tenable_keys.conf` (or `TIO_ACCESS_KEY` / `TIO_SECRET_KEY`), never logged. Per-run log in
  `logs/collect_<time>.log`, snapshots in `history/`, run appended to `run_history.json`.
- `--serve`: local server on 127.0.0.1:8765 with live **Refresh data** (asks the ACR, re-runs the export) and live
  **Run history** with per-run logs. CSV exports are also saved to `exports/`.
- Run history panel: every MCP pull and every collector run with status, scope, API calls/errors, retries and duration.
- CSV export per plugin, per use case or for all use cases, as *Findings detail* (one row per asset, plugin and port)
  and/or *Asset action list* (one row per asset). Sorted Action needed first, then ACR and AES; UTF-8 with BOM;
  comma or semicolon; formula-like values prefixed with an apostrophe. **Copy CSV** / **Show CSV text** when a
  preview pane blocks downloads.
- `scripts/bump_version.py`, offline test on a synthetic tenant (`tests/run_test.sh`), sample screenshots built from
  that synthetic tenant (`docs/samples/`), packaged `tenable-info-plugins-dashboard.skill`.

### Known MCP behaviour (tested Dec 2026)
- `vm_explorer_get_vulnerability_outputs` returns the first 10 assets per plugin regardless of ACR and cuts outputs
  at ~500 characters, so few MCP samples land in a high-ACR scope. The collector covers the scope fully.
- `vm_explorer_list_vulnerabilities` returns the top 200 plugins with tenant-wide counts; it cannot count per ACR.
- The Tenable One asset count with ACR >= N and the collector's VM-export count can differ (different inventories;
  assets without an ACR in the VM export are left out and counted in the log).
