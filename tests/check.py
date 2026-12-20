#!/usr/bin/env python3
"""Check the outputs built by run_test.sh. Prints PASS/FAIL lines; exits 1 on any FAIL.

If Playwright and a Chrome/Chromium are installed, the dashboard is also opened headless to check that it
loads without script errors and computes verdicts; otherwise those checks are skipped.
"""
import json
import os
import re
import shutil
import sys

work = sys.argv[1]
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
fails = 0


def check(cond, msg):
    global fails
    print(("PASS " if cond else "FAIL ") + msg)
    fails += 0 if cond else 1


def embedded(html, sid):
    m = re.search(r'<script id="%s" type="application/json">(.*?)</script>' % sid, html, re.S)
    return json.loads(m.group(1).replace("<\\/", "</"))


exp = json.load(open(os.path.join(work, "expect.json")))
mcp = json.load(open(os.path.join(work, "mcp_data.json")))
html = open(os.path.join(work, "dashboard.html"), encoding="utf-8").read()
html_mcp = open(os.path.join(work, "dashboard_mcp.html"), encoding="utf-8").read()
cat = json.load(open(os.path.join(ROOT, "references", "catalog.json"), encoding="utf-8"))

# catalog and collector stay in step
src = open(os.path.join(ROOT, "scripts", "collect_info_findings.py"), encoding="utf-8").read()
ids = {int(x) for x in re.search(r"DASHBOARD_PLUGINS = \[(.*?)\]", src, re.S).group(1).split(",")}
check(len(cat["plugins"]) == 200 and ids == {int(k) for k in cat["plugins"]}, "catalog has 200 plugins, identical to DASHBOARD_PLUGINS")
check(all(p["c"] in cat["cats"] for p in cat["plugins"].values()), "every plugin maps to a known use case")
check("63620" in re.search(r"SKIP_BY_DEFAULT = \{(.*?)\}", src).group(1), "plugin 63620 (product keys) skipped by default")

# MCP parse
check(len(mcp["scope"]["assets"]) == exp["assets"] and mcp["scope"]["total"] == exp["assets"], "MCP scope: every asset parsed, total matches")
check(len(mcp["counts"]) == exp["count_plugins"], "MCP counts: every plugin parsed")
check(mcp["run"]["samples_returned"] > len(mcp["findings"]), "MCP samples: out-of-scope samples dropped")
check(len(mcp["findings"]) == exp["in_scope_samples"], "MCP samples: every in-scope sample kept")
check(all(f.get("acr", 0) >= 8 for f in mcp["findings"]), "MCP samples carry ACR >= 8")

# builds
check("__CATALOG__" not in html and "__MCP__" not in html and "__COLLECTOR__" not in html, "placeholders replaced")
col = embedded(html, "d-col")
check(len(col["findings"]) == exp["findings"], "collector findings embedded")
check(embedded(html_mcp, "d-col") is None, "MCP-only build has no collector data")
hist = embedded(html, "d-hist")
check(sum(e["source"] == "collector" for e in hist) == exp["history_collector"] and sum(e["source"] == "mcp" for e in hist) == 1,
      "run history merged: collector runs + this MCP run")
check(json.load(open(os.path.join(work, "run_history_out.json"))) == hist, "--history-out matches the embedded history")
check('let L="pt"' in html and 'let L="en"' in html_mcp, "default language set (pt build, en build)")
check(not re.search(r"(?i)secret_key\s*=\s*\w{8,}|access_key\s*=\s*\w{8,}", html), "no API key material in the page")

# headless (optional)
try:
    from playwright.sync_api import sync_playwright
    exe = next((p for p in (os.environ.get("CHROME"), shutil.which("google-chrome"), shutil.which("chromium"),
                            shutil.which("chromium-browser")) if p), None)
except ImportError:
    sync_playwright, exe = None, None
if sync_playwright and exe:
    k = "const CATBY={};D.forEach(r=>CATBY[r[0]]=r);"
    if html.count(k) == 1:
        probe = os.path.join(work, "_probe.html")
        open(probe, "w", encoding="utf-8").write(html.replace(k, k + "window.__X=()=>({BY});"))
        with sync_playwright() as p:
            b = p.chromium.launch(executable_path=exe)
            pg = b.new_page()
            errs = []
            pg.on("pageerror", lambda e: errs.append(str(e)))
            pg.goto("file://" + probe)
            pg.wait_for_timeout(1500)
            pg.add_script_tag(content="{const {BY}=window.__X();const c={};for(const p in BY){c[p]=BY[p].filter(f=>f.r.v==='bad').length}document.body.dataset.v=JSON.stringify(c)}")
            v = json.loads(pg.get_attribute("body", "data-v") or "{}")
            b.close()
        check(not errs, "dashboard loads without script errors")
        check(v.get("132634", 0) > 0 and v.get("104410", 0) > 0 and v.get("159929", 0) > 0,
              "verdicts: SSLv2 attempts, credential failures and missing LSA protection marked Action needed")
    else:
        print("SKIP headless verdict check (template hook not found)")
else:
    print("SKIP headless checks (Playwright or Chrome not installed)")

print("%d check(s) failed" % fails if fails else "all checks passed")
sys.exit(1 if fails else 0)
