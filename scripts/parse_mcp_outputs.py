#!/usr/bin/env python3
"""
Turn raw Tenable MCP text results into mcp_data.json for build_dashboard.py.

Inputs (plain text, saved exactly as the MCP tools returned them):
  --assets FILE|DIR  results of tenable_one_search_assets(asset_class="DEVICE",
                     filters=[{"property":"acr","operator":">=","value":[N]}], limit=1000, offset=...)
                     one file per page ("- ID: ... / Name: ... / Class: DEVICE | AES: 948 | ACR: 9")
  --acr-min N        the ACR threshold used in that query
  --counts FILE      result of vm_explorer_list_vulnerabilities(severity="info")
  --outputs DIR      one .txt per plugin with vm_explorer_get_vulnerability_outputs(plugin_id=N)
  --failed IDS       comma-separated plugin IDs whose MCP calls failed (recorded in the run history)

With --assets, plugin-output samples are kept only for assets in the ACR scope.
Counts stay tenant-wide (the MCP cannot count per ACR); the dashboard labels them so.

Usage:
  python3 parse_mcp_outputs.py --assets work/assets --acr-min 8 --counts work/counts.txt \
      --outputs work/outputs --out work/mcp_data.json
"""
import argparse, glob, json, os, re
from datetime import datetime, timezone

def files(p):
    if not p: return []
    return sorted(glob.glob(os.path.join(p, "*.txt"))) if os.path.isdir(p) else [p]

def parse_counts(text):
    out = {}
    for m in re.finditer(r"^- Plugin (\d+): (.+?)\n\s+Severity: (\w+) \| Count: (\d+)[^\n]*\n\s+Family: (.+)$", text, re.M):
        out[int(m.group(1))] = {"n": m.group(2).strip().strip('"'), "c": int(m.group(4)), "f": m.group(5).strip()}
    return out, "more match" in text

def parse_assets(text):
    total = re.search(r"\(total: (\d+)", text)
    assets = {}
    for m in re.finditer(r"^- ID: (\S+)\s*\n\s+Name: (.*)\n\s+Class: (\w+)([^\n]*)", text, re.M):
        rest = m.group(4)
        acr = re.search(r"ACR: ([\d.]+)", rest); aes = re.search(r"AES: ([\d.]+)", rest)
        assets[m.group(1)] = {"n": m.group(2).strip(), "acr": float(acr.group(1)) if acr else None,
                              "aes": float(aes.group(1)) if aes else None}
    return assets, int(total.group(1)) if total else None

def field(h, k):
    m = re.search(k + r": ([^,]+?)(?:, [A-Z][\w ]+: |$)", h)
    return m.group(1).strip() if m else ""

def parse_outputs(text):
    finds = []
    for blk in re.split(r"(?=^Plugin \d+ Output Data:)", text, flags=re.M):
        m = re.match(r"Plugin (\d+) Output Data:", blk)
        if not m:
            continue
        pid = int(m.group(1))
        for o in re.split(r"^Output \d+:\s*$", blk, flags=re.M)[1:]:
            hm = re.search(r"Host: (.*)", o)
            if not hm:
                continue
            h = hm.group(1)
            body = o.split("Plugin Output:", 1)[1] if "Plugin Output:" in o else ""
            body = re.sub(r"\n\.\.\. limited to the first \d+ findings.*", "", body, flags=re.S)
            cut = "... (truncated)" in body
            body = "\n".join(l[4:] if l.startswith("    ") else l for l in body.replace("... (truncated)", "").split("\n")).strip()
            finds.append({"p": pid, "h": field(h, "Hostname") or field(h, "IPv4"), "ip": field(h, "IPv4"),
                          "aid": field(h, "Asset ID"), "ls": field(h, "Last Seen")[:10],
                          "o": "" if body in ("No output available.", "N/A") else body, "t": int(cut)})
    return finds

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--assets"); ap.add_argument("--acr-min", type=float)
    ap.add_argument("--counts"); ap.add_argument("--outputs"); ap.add_argument("--failed", default="")
    ap.add_argument("--out", default="mcp_data.json")
    a = ap.parse_args()
    started = datetime.now(timezone.utc)
    counts, capped = ({}, False)
    if a.counts:
        counts, capped = parse_counts(open(a.counts, encoding="utf-8").read())
    scope, scope_total = None, None
    if a.assets:
        scope = {}
        for f in files(a.assets):
            got, tot = parse_assets(open(f, encoding="utf-8").read())
            scope.update(got); scope_total = tot if tot is not None else scope_total
    finds, pulled = [], set()
    for f in files(a.outputs):
        for x in parse_outputs(open(f, encoding="utf-8").read()):
            pulled.add(x["p"]); finds.append(x)
    kept = finds
    if scope is not None:
        kept = []
        for x in finds:
            s = scope.get(x["aid"])
            if s:
                x["acr"], x["aes"] = s["acr"], s["aes"]; kept.append(x)
    failed = [int(i) for i in a.failed.split(",") if i.strip()]
    run = {"id": started.strftime("%Y%m%d_%H%M%S"), "source": "mcp", "started": started.isoformat(timespec="seconds"),
           "status": "partial" if failed else "success", "acr_min": a.acr_min,
           "assets_in_scope": len(scope) if scope is not None else None, "assets_in_scope_total": scope_total,
           "plugins_pulled": len(pulled), "samples_returned": len(finds), "findings": len(kept),
           "plugins": len({x["p"] for x in kept}), "counts_plugins": len(counts), "failed_plugins": failed}
    doc = {"generated": started.strftime("%Y-%m-%d %H:%M UTC"), "source": "mcp", "acr_min": a.acr_min,
           "scope": {"acr_min": a.acr_min, "assets": scope, "total": scope_total} if scope is not None else None,
           "counts": counts, "counts_capped": capped, "run": run,
           "note": "Tenable MCP: up to 10 assets per plugin, kept only when the asset is in the ACR scope; counts are tenant-wide.",
           "findings": kept}
    json.dump(doc, open(a.out, "w"), separators=(",", ":"))
    print("scope: %s assets with ACR >= %s%s | counts: %d plugins | samples: %d returned, %d in scope across %d plugins%s -> %s" % (
        len(scope) if scope is not None else "no", a.acr_min,
        "" if scope is None or scope_total in (None, len(scope)) else " (WARNING: query total %d, pages parsed %d: pull the missing pages)" % (scope_total, len(scope)),
        len(counts), len(finds), len(kept), run["plugins"], " | failed: %s" % failed if failed else "", a.out))

if __name__ == "__main__":
    main()
