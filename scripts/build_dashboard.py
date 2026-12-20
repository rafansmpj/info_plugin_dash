#!/usr/bin/env python3
"""
Build the standalone Informational plugins action dashboard.

  python3 build_dashboard.py --mcp work/mcp_data.json \
      [--collector info_findings.json] [--history run_history.json] [--prev-dashboard dashboard.html] \
      [--history-out work/run_history.json] [--lang en|pt] [--out work/dashboard.html]

Embeds the use-case/team catalog, the MCP data (ACR scope, counts, samples), the
collector file (optional) and the run history. Run history is merged from, in order:
--prev-dashboard (history embedded in the last build), --history (run_history.json from
Downloads/Collect_info_findings, which the collector updates on every run) and the MCP
run in --mcp. --history-out writes the merged list so it can be copied back to the
customer folder (the collector keeps appending to it).
"""
import argparse, json, os, re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def js(obj):
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).replace("</", "<\\/")

def load(p):
    with open(p, encoding="utf-8") as f:
        return json.load(f)

def prev_history(path):
    try:
        s = open(path, encoding="utf-8").read()
        m = re.search(r'<script id="d-hist" type="application/json">(.*?)</script>', s, re.S)
        return json.loads(m.group(1).replace("<\\/", "</")) if m else []
    except (OSError, ValueError):
        return []

def merge(*lists):
    seen = {}
    for lst in lists:
        for e in lst or []:
            if isinstance(e, dict) and e.get("id") and e.get("source"):
                seen[(e["source"], e["id"])] = e
    return sorted(seen.values(), key=lambda e: e.get("started") or e["id"])[-300:]

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--mcp"); ap.add_argument("--collector"); ap.add_argument("--history")
    ap.add_argument("--prev-dashboard"); ap.add_argument("--history-out")
    ap.add_argument("--lang", default="en", choices=["en", "pt"]); ap.add_argument("--out", default="dashboard.html")
    a = ap.parse_args()
    cat = load(os.path.join(ROOT, "references", "catalog.json"))
    ids = {int(k) for k in cat["plugins"]}
    m = re.search(r"DASHBOARD_PLUGINS = \[(.*?)\]", open(os.path.join(ROOT, "scripts", "collect_info_findings.py"), encoding="utf-8").read(), re.S)
    if not m or {int(x) for x in m.group(1).split(",")} != ids:
        raise SystemExit("collect_info_findings.py DASHBOARD_PLUGINS differs from references/catalog.json: keep them identical")
    mcp = load(a.mcp) if a.mcp else {"source": "mcp", "generated": "", "counts": {}, "findings": []}
    col = load(a.collector) if a.collector else None
    if col is not None and not isinstance(col.get("findings"), list):
        raise SystemExit("--collector file has no findings list")
    if col is not None:
        extra = {f["p"] for f in col["findings"]} - ids
        if extra:
            print("WARNING: collector file has %d plugins outside the dashboard (old collector?): dropped %s" % (len(extra), sorted(extra)[:10]))
            col["findings"] = [f for f in col["findings"] if f["p"] in ids]
    hist = merge(prev_history(a.prev_dashboard) if a.prev_dashboard else [],
                 load(a.history) if a.history and os.path.exists(a.history) else [],
                 [mcp["run"]] if mcp.get("run") else [])
    if col is not None and not any(e["source"] == "collector" for e in hist):
        hist = merge(hist, [{"id": re.sub(r"\D", "", col.get("generated", ""))[:14] or "collector", "source": "collector",
                             "started": col.get("generated"), "status": "success", "acr_min": col.get("acr_min"),
                             "findings": len(col["findings"]), "plugins": len({f["p"] for f in col["findings"]}),
                             "assets_in_scope": col.get("assets_in_scope"), "note": "from info_findings.json (no run_history.json)"}])
    if mcp.get("acr_min") is not None and col is not None and col.get("acr_min") is not None and float(col["acr_min"]) != float(mcp["acr_min"]):
        print("WARNING: MCP scope ACR >= %s but collector file ACR >= %s; the dashboard shows both values." % (mcp["acr_min"], col["acr_min"]))
    tpl = open(os.path.join(ROOT, "assets", "dashboard_template.html"), encoding="utf-8").read()
    html = (tpl.replace("__CATALOG__", js(cat)).replace("__MCP__", js(mcp)).replace("__COLLECTOR__", js(col))
               .replace("__HISTORY__", js(hist)).replace("__LANG__", a.lang))
    open(a.out, "w", encoding="utf-8").write(html)
    if a.history_out:
        json.dump(hist, open(a.history_out, "w", encoding="utf-8"), indent=1)
    print("Wrote %s (%d KB): ACR scope >= %s (%s assets), MCP samples %d findings, collector %s, history %d runs (%d MCP, %d collector)" % (
        a.out, os.path.getsize(a.out) // 1024, mcp.get("acr_min"), len((mcp.get("scope") or {}).get("assets") or {}),
        len(mcp.get("findings", [])), "%d findings" % len(col["findings"]) if col else "not included",
        len(hist), sum(e["source"] == "mcp" for e in hist), sum(e["source"] == "collector" for e in hist)))

if __name__ == "__main__":
    main()
