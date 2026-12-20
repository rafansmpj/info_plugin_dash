# Tenable Info Plugins Action Dashboard - Claude Skill for Claude Desktop and Claude Code

A Claude skill for Claude Desktop / claude.ai and Claude Code. It uses the Tenable Hexa AI MCP and a read-only collector script to turn Tenable **Informational** plugin output into actions: an interactive dashboard, scoped to the assets whose ACR is at or above a value you pick, that tells each team what the Info findings on their critical assets mean and what to do next.

**Version 1.0.0** · collector `3.2` · see [CHANGELOG](CHANGELOG.md)

## What it does

Info plugins are usually ignored because there are thousands of them and none has a severity. Yet their output says which services still answer SSLv2, which hosts the scanner could not log into, where Print Spooler or LLMNR is on, who is in the local Administrators group. This skill reads that output and turns it into verdicts.

- **ACR-scoped.** Every run asks for a minimum ACR (Asset Criticality Rating). Only assets with ACR ≥ N are shown, so the view stays on the assets that matter.
- **200 plugins, 10 use cases, 8 teams.** `references/catalog.json` maps 200 Info plugins to use cases (asset discovery, network exposure, crypto/TLS/SSH, scan health and credential coverage, software and patch, identity and privilege, Windows/Linux hardening, threat hunting/DFIR, web server surface, OT/ICS) and to the teams that own them (Vulnerability Management, SOC / Threat Hunting, Red Team, Infra / IT Ops, GRC, IAM, AppSec, OT Security).
- **Verdict per asset.** Pick a team, a use case and a plugin. Each in-scope asset's plugin output is parsed into a verdict (**Action needed**, **Review**, **OK**, **Context**), a one-line summary, the key facts (protocol, port, user, versions, settings) and the next step, with the raw output one click away.
- **Two data sources.** The Tenable MCP gives the exact ACR scope from Tenable One, tenant-wide Info counts and output samples. The collector script, run on the customer machine, exports every open Info finding of the 200 dashboard plugins (and only those) with full output, port, OS, ACR, AES and tags. Collector data wins wherever it exists; MCP samples fill the rest.
- **Run history and logs.** Every MCP pull and every collector run is recorded in `run_history.json` and shown in the **Run history** panel: status, scope, findings, API calls and errors, retries, duration. Each collector run writes `logs/collect_<time>.log` with every API call.
- **Live Refresh.** `collect_info_findings.py --serve` opens the dashboard on `http://127.0.0.1:8765`; **Refresh data** asks for the ACR, re-runs the export and reloads.
- **CSV export.** Per plugin, per use case or for all use cases, as *Findings detail* (one row per asset, plugin and port) and/or *Asset action list* (one row per asset, ready for tickets and owners). Sorted Action needed first, then ACR and AES. Opens in Excel with accents intact.
- **Read-only.** The MCP calls and the collector only read. Nothing in the tenant is created, changed or deleted.

Audience: vulnerability management and exposure management teams, SOC and threat hunters, red teams, infrastructure and IT operations, GRC, IAM, AppSec, OT security, MSSP partners and Channel SEs.

### Sample Report

Screenshots built from the synthetic tenant in `tests/` (34 invented assets, all names and IPs made up), not from a customer tenant.

**Overview: ACR scope, team and use-case filters, export row, plugin list and the verdict mix for one plugin**

![Overview](docs/samples/01_overview.png)

**One use case and one plugin: what it tells you, why it matters, what to do, and every in-scope asset with its verdict**

![Use case and plugin detail](docs/samples/02_use_case_plugin.png)

**An asset expanded: parsed facts, ACR / AES, tags, next step and the raw plugin output**

![Asset verdict with parsed facts](docs/samples/03_asset_verdict_output.png)

**Team filter: the use cases a team owns stay highlighted**

![Team filter](docs/samples/04_team_filter.png)

**Run history: every MCP pull and collector run with status, scope, API calls and errors, duration and log**

![Run history](docs/samples/05_run_history.png)

**CSV export: scope, layout, delimiter and full plugin output, with Download, Copy and Show CSV text**

![CSV export](docs/samples/06_csv_export.png)

## Quick Start (5 minutes)

### 1. Prerequisites

- Claude Desktop (or Claude Code, or another Claude environment with skills support).
- A Tenable MCP server (Tenable Hexa AI MCP), connected and authenticated, with read access to Tenable One assets (`tenable_one_search_assets`) and Tenable VM (`vm_explorer_list_vulnerabilities`, `vm_explorer_get_vulnerability_outputs`).
- ACR in the tenant (Tenable One / Lumin).
- For the collector: Python 3.8+ on the customer machine (standard library only) and a Tenable VM API key pair with read and export permission. A read-only user is enough.
- Python 3 in the skill's environment (standard library only).

### 2. Installation

Pick one:

- **Claude Desktop:** download [`tenable-info-plugins-dashboard.skill`](tenable-info-plugins-dashboard.skill), then upload it in Claude Desktop's Skills settings.
- **Claude Code:** clone this repository into your skills directory. The skill is then available in every project:

```
git clone https://github.com/rafansmpj/info_plugin_dash.git ~/.claude/skills/tenable-info-plugins-dashboard
```

  For a single project, clone it into `.claude/skills/tenable-info-plugins-dashboard` inside that project instead. Invoke it with `/tenable-info-plugins-dashboard` or by asking for the Info plugins dashboard.

The repository root is the skill: `SKILL.md`, `references/catalog.json` (plugins → use cases and teams), `assets/dashboard_template.html` (the page), `scripts/parse_mcp_outputs.py` + `scripts/build_dashboard.py` (renderer), `scripts/collect_info_findings.py` (customer-side collector) and `scripts/bump_version.py` (version bump).

### 3. Configure

- Make sure the Tenable MCP connector is active in the same Claude environment.
- On the customer machine, the skill places the collector in `Downloads/Collect_info_findings/`. Create `tenable_keys.conf` there (the first run writes an empty template with permissions 600):

```
access_key = <access key>
secret_key = <secret key>
```

  Or set `TIO_ACCESS_KEY` / `TIO_SECRET_KEY`. Never paste keys in the chat: the skill never asks for, reads or displays them, and the log never contains them.
- Optional: edit `references/catalog.json` to move plugins between use cases or change team ownership. Keep `DASHBOARD_PLUGINS` in `scripts/collect_info_findings.py` identical; the builder refuses to build if they differ.

### 4. Where files go

| | Claude Desktop / claude.ai | Claude Code |
|---|---|---|
| MCP scratch (`assets/`, `counts.txt`, `outputs/`, `mcp_data.json`) | `work/` in the session | `work/` in the working folder |
| Collector, keys, `info_findings.json`, `run_history.json`, `logs/`, `history/`, `exports/` | `Downloads/Collect_info_findings/` on the customer machine | same |
| Dashboard | delivered as a download and written back to `Downloads/Collect_info_findings/` | same |

## Usage

Each run asks three questions up front: the minimum ACR, the language (EN/PT) and whether this is a new dashboard or a refresh. Then it pulls the MCP data, places the collector, asks you to run it and builds the full dashboard.

```
"Build the Tenable Info plugins dashboard for ACR 8 and above"
"Refresh my Tenable Info plugins dashboard (ACR >= 8)"
"Which of my critical assets still answer SSLv2?"
"Here is info_findings.json from the collector"
"Painel de plugins informacionais em português"
```

**The cycle**

1. **MCP pull:** the skill saves the ACR scope, the Info counts and output samples, and builds a first dashboard.
2. **Collector run** on the customer machine, with the same ACR:

```
macOS / Linux
  cd ~/Downloads/Collect_info_findings
  python3 collect_info_findings.py --acr-min 8

Windows
  cd %USERPROFILE%\Downloads\Collect_info_findings
  py collect_info_findings.py --acr-min 8
```

3. **Full build:** the skill merges collector data, MCP data and the run history into `dashboard.html`.
4. **Follow-up:** run the collector again (or use **Refresh data** under `--serve`) after remediation, and ask Claude to refresh the MCP side. Run history keeps every run.

## Outputs

- `dashboard.html` — standalone interactive dashboard (English/Portuguese toggle), also in `Downloads/Collect_info_findings/`.
- `info_findings.json` — the latest collector export; timestamped copies in `history/`.
- `run_history.json` — one entry per MCP pull and per collector run.
- `logs/collect_<time>.log` — every API call, status and timing of one collector run.
- `exports/info_<use-case>_acr<N>_<yyyymmdd-hhmm>_findings.csv` / `_assets.csv` — CSV exports saved when the dashboard runs under `--serve`.

## Data flows

- **MCP:** read through the Tenable MCP connected to your Claude environment.
- **Collector:** calls only the Tenable VM export endpoints (`/assets/export`, `/vulns/export`) at `cloud.tenable.com` (or `TIO_BASE_URL`) from the customer machine, with the customer's own keys. It requests only the 200 dashboard plugins.
- **`--serve`:** binds to `127.0.0.1` only and answers a fixed set of routes (`/`, `/api/data`, `/api/history`, `/api/status`, name-checked log files, `POST /api/export` writing only `exports/info_*.csv`, and `POST /api/refresh` with a localhost Host header and the dashboard's request header). The keys file is never served.
- **Renderer:** runs locally in Python and makes no network calls. The dashboard page makes no network calls either.

## Known limitations

- **MCP samples are thin.** The MCP returns the first 10 assets per plugin regardless of ACR and cuts outputs at about 500 characters, so few samples land in a high-ACR scope. The collector is what covers the scope fully.
- **Counts are tenant-wide.** `vm_explorer_list_vulnerabilities` returns the top 200 Info plugins with tenant-wide counts; it cannot count per ACR.
- **Two inventories.** The Tenable One asset count for ACR ≥ N and the collector's VM-export count can differ. Assets with no ACR in the VM export are left out and counted in the log.
- **Plugin 63620** (Windows product keys) is in the catalog but never pulled by the MCP step and skipped by the collector by default.
- **Verdicts are rule-based.** They come from rules applied to the plugin output text, so an output format the rules don't know can get a wrong or generic verdict. The raw output is always shown next to the verdict; check it before acting.
- **Downloads in preview panes.** Claude's file preview and artifact viewers block downloads. Open `dashboard.html` from the folder in a browser, or use `--serve`; **Copy CSV** and **Show CSV text** work everywhere.

## Testing

`tests/run_test.sh` builds a synthetic tenant (no Tenable access needed), parses its MCP text, builds an MCP-only and a full dashboard, then checks catalog/collector consistency, scope and sample filtering, history merge and the absence of key material. With Playwright and Chrome installed it also opens the page headless and checks verdicts:

```
bash tests/run_test.sh
```

## Repository layout

```
info_plugin_dash/
├── README.md                 this file
├── LICENSE                   MIT
├── SKILL.md                  skill instructions
├── CHANGELOG.md
├── VERSION
├── listing.yaml
├── assets/                   dashboard_template.html
├── references/               catalog.json (200 plugins → use cases and teams)
├── scripts/                  parse_mcp_outputs.py, build_dashboard.py, collect_info_findings.py, bump_version.py
├── tests/                    synthetic tenant + offline test
├── docs/samples/             sample screenshots (synthetic tenant)
└── tenable-info-plugins-dashboard.skill   packaged skill for Claude Desktop
```

## License

MIT — see [LICENSE](LICENSE).
