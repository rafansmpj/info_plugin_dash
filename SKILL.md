---
name: "tenable-info-plugins-dashboard"
metadata:
  version: "1.0.0"
description: Read-only Tenable Informational plugins action dashboard (standalone HTML, EN/PT) for assets with ACR at or above N; asks ACR, language and new-or-refresh on every run. Maps 200 Info plugins to 10 use cases and 8 teams; pick team, use case, plugin to see each asset's output as a verdict (Action needed/Review/OK), facts and next step. Pulls ACR scope, counts, samples via the Tenable MCP, then has the user run a collector (Downloads/Collect_info_findings, keys in tenable_keys.conf, --acr-min N) that exports only the 200 dashboard plugins and logs every API call. Shows MCP and collector run history with logs; Refresh re-runs the collector when served; each use case exports to CSV (findings or per-asset action list). ALWAYS use for Info plugins dashboard, Info findings by ACR, plugin output per asset, refresh my Info plugins dashboard, Info CSV export, or an uploaded info_findings.json / run_history.json. PT - painel de plugins informacionais, plugins Info por ACR, atualizar painel Info, exportar CSV.
---

# Tenable Info plugins action dashboard (ACR-scoped)

Builds one standalone HTML dashboard for the assets with **ACR ≥ N** (N asked on every run) from two sources:

| Source | What it gives | Limits |
|---|---|---|
| Tenable MCP (Claude pulls it) | Exact list of assets with ACR ≥ N (Tenable One); Info counts for the top 200 plugins; plugin output samples | Samples: 10 assets per plugin, kept only when the asset is in scope; outputs cut at ~500 chars; counts are tenant-wide (the MCP cannot count per ACR) |
| `collect_info_findings.py --acr-min N` (user runs it) | Every open Info finding of the 200 dashboard plugins (and only those) with full output, port, OS, ACR, AES and tags, for assets with ACR ≥ N | Needs API keys on the customer machine; ACR needs Tenable One / Lumin |

In the page, collector data wins for every plugin it covers; MCP samples fill the rest. Every MCP pull and every collector run is recorded in `run_history.json` and shown in the dashboard's **Run history** panel; each collector run also writes `logs/collect_<time>.log` with every API call for troubleshooting.

Each use case can be exported to CSV from the dashboard (findings detail and/or a per-asset action list, details in Step 5).

Everything is read-only. Output follows the user's conventions: standalone HTML with inline CSS/JS, dark design system (#44494B / #E7FF00), EN/PT toggle, technical terms in English.

Files:
- `scripts/parse_mcp_outputs.py`: raw MCP text (ACR asset list, counts, outputs) → `mcp_data.json` with the run entry
- `scripts/collect_info_findings.py`: customer-side collector (dashboard plugins only, ACR filter, execution log, run history, `--serve` with live Refresh)
- `scripts/build_dashboard.py`: catalog + MCP + collector + history → `dashboard.html` (+ merged `run_history.json`)
- `assets/dashboard_template.html`, `references/catalog.json` (200 plugins → 10 use cases, 8 teams)

## Step 0 · Ask the initial questions on every execution (mandatory)

**Every time this skill runs, ask all three questions below in one AskUserQuestion call before any other tool call** (no MCP pull, no file read, no build first). This applies to the first run, to every refresh ("Refresh my Tenable Info plugins dashboard"), to a second run in the same chat, and when the user uploads `info_findings.json` or `run_history.json`. Never skip a question because it was answered earlier in the chat, and never reuse an earlier answer without asking: earlier answers may only pre-fill the default.

1. **Minimum ACR** (`kind: "number"`, min 1, max 10, step 1; default: the last value used in this chat, else 8): "Pull Info data for assets with ACR greater than or equal to?"
2. **Language** (choice): English / Português (default: the last value used, else the language the user writes in).
3. **New dashboard or refresh** (choice): "New dashboard" / "Refresh an existing dashboard" (refresh → reuse the previous `dashboard.html` / `run_history.json` for history).

If AskUserQuestion is not available (scheduled or unattended run), ask the same three questions in plain text and wait; if no one can answer, stop and say which answers are needed. Call the answer to 1 **N**. Work in `work/`.

## Step 1 · Pull what the MCP can give (scoped to ACR ≥ N)

1. **Scope**: `tenable_one_search_assets(asset_class="DEVICE", filters='[{"property":"acr","operator":">=","value":[N]}]', sort="aes:desc", limit=1000, offset=0)`. Save each page **verbatim** to `work/assets/page_<offset>.txt`; if `total` > what you have, call again with `offset` += 1000 until all pages are saved.
2. **Counts**: `vm_explorer_list_vulnerabilities(severity="info")` → save verbatim to `work/counts.txt`.
3. **Samples**: for each key plugin, `vm_explorer_get_vulnerability_outputs(plugin_id=P)` (parallel batches of 8-10) → save verbatim to `work/outputs/P.txt`. Do not summarise or reformat.
   Key plugins: `149334 56984 121010 132634 10863 45410 153588 277650 84502 159929 159817 162174 151440 100871 160301 21745 104410 19506 11936 56468 22964 66334 10902 83303 11457 16193 92365 43111 91 93 764522 168007 168149`
   Retry a timed-out call once; list plugins that still fail in `--failed`. Never pull plugin 63620 (Windows product keys).
4. Parse:
   ```
   python3 scripts/parse_mcp_outputs.py --assets work/assets --acr-min N --counts work/counts.txt \
       --outputs work/outputs [--failed 123,456] --out work/mcp_data.json
   ```
   If it warns that the query total is larger than the pages parsed, pull the missing pages and rerun.
   Tell the user plainly how many in-scope assets exist and how many MCP samples landed in scope (often few: the MCP returns the first 10 assets per plugin regardless of ACR). The collector is what covers the scope fully.
5. Get the existing history if there is one: with the bridge, stage `~/Downloads/Collect_info_findings/run_history.json` (and the previous `dashboard.html` if the history file is missing); otherwise use files the user attached.
6. First build (MCP only):
   ```
   python3 scripts/build_dashboard.py --mcp work/mcp_data.json [--history <run_history.json>] \
       [--prev-dashboard <old dashboard.html>] --history-out work/run_history.json --lang <en|pt> --out work/dashboard.html
   ```

## Step 2 · Put the collector in Downloads/Collect_info_findings

Folder: macOS/Linux `~/Downloads/Collect_info_findings/`, Windows `%USERPROFILE%\Downloads\Collect_info_findings\`.
It holds `collect_info_findings.py`, `dashboard.html`, `run_history.json`, and the user's `tenable_keys.conf`:
```
access_key = <access key>
secret_key = <secret key>
```
(The first run writes an empty template with permissions 600 if the file is missing.)

- **Bridge available** (`mcp__remote-devices__*`): `get_device_info`, `device_request_folder_access` for Downloads (reason: create Collect_info_findings and copy the collector, dashboard and history), create the folder (`device_bash mkdir -p` where available) and write the three files with `device_commit_files`. On a refresh, replace `collect_info_findings.py` too (the script may have changed).
- **No bridge**: send `scripts/collect_info_findings.py`, `work/dashboard.html` and `work/run_history.json` with SendUserFile; tell the user to put them in the folder (replace older copies).

Keys rule: never ask for API keys in chat, never write them, never read, stage or display `tenable_keys.conf`. If keys are pasted in chat, tell the user not to and to put them only in the file. A read-only Tenable user is enough; ACR requires Tenable One / Lumin.

## Step 3 · Ask the user to run the collector with the same ACR

Send with SendUserMessage (dashboard language), then AskUserQuestion: "Collector finished" / "It failed" / "Skip: MCP data only".
```
macOS / Linux
  cd ~/Downloads/Collect_info_findings
  python3 collect_info_findings.py --acr-min N

Windows
  cd %USERPROFILE%\Downloads\Collect_info_findings
  py collect_info_findings.py --acr-min N
```
The collector requests only the 200 plugins the dashboard uses (built into the script, identical to `references/catalog.json`) and nothing else; there is no option to pull other plugins. `--plugins` accepts a subset of those IDs only. Tags are included by default (`--no-tags` to drop them).
What the script does: assets export → keeps asset IDs with ACR ≥ N → Info vulnerability export filtered to the 200 dashboard plugin IDs → keeps findings on those assets → writes `info_findings.json`, a copy in `history/`, `logs/collect_<time>.log`, and appends the run to `run_history.json`.

Then fetch the results (never the keys file):
- bridge: `device_stage_files` on exactly `…/Collect_info_findings/info_findings.json` and `…/Collect_info_findings/run_history.json`;
- otherwise ask the user to attach both.

**If it failed**: ask for (or stage) the newest `logs/collect_<time>.log` and read it. Common causes, all visible in the log:
- `HTTP 401` → wrong keys in `tenable_keys.conf`; `HTTP 403` → API user lacks VM/export permission;
- `No ACR values in the assets export` → no Tenable One / Lumin license or the user cannot see ACR (the log lists the asset fields returned);
- `Network error` → proxy/firewall to cloud.tenable.com; `HTTP 429` → rate limit (the script retries; run later if it keeps failing);
- `No asset has ACR >= N` → choose a lower N.

## Step 4 · Build the full dashboard

```
python3 scripts/build_dashboard.py --mcp work/mcp_data.json --collector <info_findings.json> \
    --history <run_history.json from the folder> --history-out work/run_history.json --lang <en|pt> --out work/dashboard.html
```
The builder warns if the collector ran with a different ACR than the MCP scope; the dashboard then shows both values. Check the page opens without errors (headless browser if available). If the collector file is over ~40 MB, build without `--collector` and point the user to **Load collector file** or `--serve`.

## Step 5 · Deliver

1. Send `work/dashboard.html` with SendUserFile (`display: "attach"`, so it is downloaded and opened in a browser, where CSV downloads work, rather than only previewed).
2. Write `work/dashboard.html` and `work/run_history.json` back to `Downloads/Collect_info_findings/` (bridge) or tell the user to replace them there, so the history includes this MCP run and `--serve` shows the latest build.
3. Explain Refresh, history and export in 4 lines:
   - `python3 collect_info_findings.py --acr-min N --serve` opens the dashboard at http://127.0.0.1:8765; there **Refresh data** asks for the ACR, re-runs the export and reloads; **Run history** reads `run_history.json` live and opens each run's log.
   - Opened as a file, Refresh shows the commands for the chosen ACR; Run history shows the runs known at build time.
   - **Export CSV**: the **Export** row in the top filter bar ("Export use case to CSV: <use case>" and "Export all use cases") and the button at the top of each use case's plugin list. Scope = this use case / this plugin / all use cases; layout = *Findings detail* (one row per asset, plugin and port: verdict, summary, next step, use case, owner teams, plugin, host, IP, port, OS, ACR, AES, tags, asset ID, last seen, key facts, flags, data source, optional full plugin output) and/or *Asset action list* (one row per asset: Action needed / Review / OK counts, plugins to fix and review with their summaries, next steps, use cases). Sorted Action needed first, then ACR and AES; UTF-8 with BOM; comma or semicolon (default semicolon in PT for Excel PT-BR); formula-like values prefixed with an apostrophe. Files are named `info_<use-case>_acr<N>_<yyyymmdd-hhmm>_findings.csv` / `_assets.csv`. With `--serve`, each export is also saved to `Downloads/Collect_info_findings/exports/`. Preview panes (Claude's file preview, artifact viewers) block downloads: the dialog says so, and **Copy CSV** / **Show CSV text** still give the content. Tell the user to open `dashboard.html` from the folder in their browser (or use `--serve`) for one-click downloads.
   - MCP data refreshes when the user asks Claude "Refresh my Tenable Info plugins dashboard (ACR >= N)": rerun Steps 0-4, starting with all Step 0 questions.
4. Summarise in 4-6 lines: ACR scope (N, in-scope assets), plugins with the most Action-needed assets, scan blind spots (21745, 104410), collector run status (API calls, errors, retries), and one next step per team with findings. Use numbers from the data only.

## Collector server safety

`--serve` binds to 127.0.0.1 only and answers only `/`, `/api/data`, `/api/history`, `/api/status`, `/api/logs/collect_<time>.log` (name-checked), `POST /api/export` (writes only `exports/info_*.csv`), and `POST /api/refresh` with the dashboard's `X-Requested-By` header, a localhost Host header and `acr_min` 0-10. The keys file is never served; logs never contain key values.
