#!/usr/bin/env python3
"""
Tenable Info Plugin Collector (read-only)            version 3.2
=============================================================
Exports the open Informational findings of the 200 plugins the dashboard uses
(and no other plugin) from Tenable Vulnerability Management, with the full plugin output,
for the assets whose ACR (Asset Criticality Rating) is greater than or equal to
the value you choose, and writes info_findings.json next to this script.

Folder on the customer machine (keep everything together):
    ~/Downloads/Collect_info_findings/
        collect_info_findings.py   this script
        tenable_keys.conf          API keys (you create it; first run writes a template)
        info_findings.json         latest result (the dashboard reads it)
        run_history.json           one entry per run (collector and MCP), shown in the dashboard
        logs/collect_<time>.log    execution log of each run: every API call, status, timing, errors
        history/                   timestamped copies of every info_findings.json
        exports/                   CSV exports saved from the dashboard when it runs with --serve
        dashboard.html             optional, for --serve

tenable_keys.conf:
    access_key = <your access key>
    secret_key = <your secret key>
Environment variables TIO_ACCESS_KEY / TIO_SECRET_KEY override the file.
The keys are never written to the log, the history or the output.

How the ACR filter works
    The VM vulnerability export cannot filter by ACR, so the script first runs an
    assets export (it carries acr_score for Tenable One / Lumin customers), keeps the
    asset IDs with ACR >= --acr-min, then exports the Info findings and keeps only the
    ones on those assets. Assets with no ACR are left out and counted in the log.

Usage
    python3 collect_info_findings.py --acr-min 8            # the dashboard plugins, assets with ACR >= 8
    python3 collect_info_findings.py --acr-min 8 --plugins 159929,151440   # a subset of the dashboard plugins
    python3 collect_info_findings.py --acr-min 8 --serve    # dashboard at http://127.0.0.1:8765 with live Refresh
    Without --acr-min the script asks for it.
Windows: use "py" in place of "python3". Python 3.8+, standard library only.
Read-only: only export endpoints are called; nothing in the tenant changes.
"""
import argparse, json, os, platform, re, stat, sys, threading, time, urllib.error, urllib.request, webbrowser
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "3.2"
HERE = os.path.dirname(os.path.abspath(__file__))
KEYS_FILE = os.path.join(HERE, "tenable_keys.conf")
OUT_FILE = os.path.join(HERE, "info_findings.json")
DASH_FILE = os.path.join(HERE, "dashboard.html")
HIST_FILE = os.path.join(HERE, "run_history.json")
LOG_DIR = os.path.join(HERE, "logs")
SNAP_DIR = os.path.join(HERE, "history")
EXPORT_DIR = os.path.join(HERE, "exports")
BASE = os.environ.get("TIO_BASE_URL", "https://cloud.tenable.com")
# The 200 plugins the dashboard lists (references/catalog.json). The collector requests these and nothing else.
DASHBOARD_PLUGINS = [91,22964,764522,24260,43111,19506,11936,45590,21643,10287,57041,56984,10863,54615,86420,136318,35716,11219,156899,10107,110,25220,20094,66334,70544,70657,10267,10881,132634,149334,12053,181418,117887,55472,141118,56468,153588,64582,11011,171410,168980,58651,39520,138330,14788,97993,110095,0,14272,21745,104410,42822,25203,18,170170,95928,33276,22869,90707,110483,25202,179200,34098,157358,121010,151883,174788,11111,182848,182774,45405,106716,93,209654,100871,35351,45433,10150,10386,168007,10785,56310,45432,186361,45410,84239,57033,83303,24269,17651,10902,10859,10456,10400,10395,44401,34220,193143,72482,70331,70329,48942,48337,34096,92366,92365,24272,11457,10396,151440,148541,92435,92369,92368,58452,24270,162174,161502,160301,159929,159817,103871,92370,92364,63620,63080,58181,51351,48763,92424,72367,34252,20811,162560,155963,38689,38153,92434,71246,125835,160486,44871,178102,139785,105793,92429,164690,92367,52001,94761,92371,152742,92415,277650,118237,192709,168149,72684,171956,187318,25221,189731,92421,92372,179947,126527,62042,93962,16193,131023,84502,70630,70629,70624,70622,70621,70620,70618,70617,70615,70613,10394,171077,133964,70626,70623,92363,70625,100574,70616,277654,99364,66424,171860,170631,91815,200493,161691,160576,33139]
SKIP_BY_DEFAULT = {63620}  # returns Windows product keys (license secrets)
ACR_KEYS = ("acr_score", "acr", "asset_criticality_rating")
AES_KEYS = ("exposure_score", "aes", "asset_exposure_score")
TEMPLATE = """# Tenable Vulnerability Management API keys for collect_info_findings.py
# Create them in Tenable: Settings > My Account > API Keys. A read-only user is enough.
# Keep this file private: it stays on this machine and is only sent as the X-ApiKeys header to cloud.tenable.com.
access_key =
secret_key =
"""

class ExportError(Exception):
    pass

# ---------------------------------------------------------------- run log
class RunLog:
    """Execution log for one run: logs/collect_<time>.log. Never receives key values."""
    def __init__(self, echo=print):
        os.makedirs(LOG_DIR, exist_ok=True)
        self.started = datetime.now(timezone.utc)
        base = self.started.strftime("%Y%m%d_%H%M%S")
        self.id, n = base, 1
        while os.path.exists(os.path.join(LOG_DIR, "collect_%s.log" % self.id)):
            n += 1; self.id = "%s_%d" % (base, n)
        self.path = os.path.join(LOG_DIR, "collect_%s.log" % self.id)
        self.f = open(self.path, "a", encoding="utf-8")
        self.echo, self.calls, self.errors, self.retries, self.tail = echo, 0, 0, 0, []
    def _w(self, level, msg):
        line = "%s | %-5s | %s" % (datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3], level, msg)
        self.f.write(line + "\n"); self.f.flush()
        return line
    def info(self, msg):
        self._w("INFO", msg); self.tail.append(msg); self.echo(msg)
    def warn(self, msg):
        self._w("WARN", msg); self.tail.append("WARNING: " + msg); self.echo("WARNING: " + msg)
    def error(self, msg):
        self._w("ERROR", msg); self.tail.append("ERROR: " + msg); self.echo("ERROR: " + msg)
    def api(self, method, path, status, secs, size, attempt, note=""):
        self.calls += 1
        self._w("API", "%s %s | HTTP %s | %.2fs | %s bytes | attempt %d%s" % (method, path, status, secs, size, attempt, (" | " + note) if note else ""))
    def close(self):
        self.f.close()

def say(msg):
    print(datetime.now().strftime("%H:%M:%S"), msg, flush=True)

# ---------------------------------------------------------------- keys
def load_keys(log=None):
    a, s = os.environ.get("TIO_ACCESS_KEY"), os.environ.get("TIO_SECRET_KEY")
    if a and s:
        if log: log.info("API keys: from environment variables TIO_ACCESS_KEY / TIO_SECRET_KEY")
        return a, s
    if not os.path.exists(KEYS_FILE):
        with open(KEYS_FILE, "w") as f:
            f.write(TEMPLATE)
        try: os.chmod(KEYS_FILE, stat.S_IRUSR | stat.S_IWUSR)
        except OSError: pass
        raise ExportError("Created %s. Add access_key and secret_key to it, save, and run again." % KEYS_FILE)
    vals = {}
    with open(KEYS_FILE, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line[0] in "#;[" or "=" not in line:
                continue
            k, v = line.split("=", 1)
            vals[k.strip().lower().replace("-", "_")] = v.strip().strip('"').strip("'")
    a, s = vals.get("access_key"), vals.get("secret_key")
    if not a or not s:
        raise ExportError("%s is missing access_key or secret_key. Fill both and run again." % KEYS_FILE)
    if log:
        log.info("API keys: from tenable_keys.conf (values not logged)")
        if os.name != "nt" and os.stat(KEYS_FILE).st_mode & (stat.S_IRGRP | stat.S_IROTH):
            log.warn("tenable_keys.conf is readable by other users; run: chmod 600 tenable_keys.conf")
    return a, s

# ---------------------------------------------------------------- API
HINTS = {400: "request rejected: check the filters (plugin IDs, state)",
         401: "authentication failed: check access_key / secret_key in tenable_keys.conf",
         403: "permission denied: the API user needs at least Basic/Scan Operator access to VM data and export rights",
         404: "endpoint or export not found: the export may have expired; run again",
         409: "an export is already running for this user; wait and run again",
         429: "rate limited by Tenable: the script waits and retries",
         500: "Tenable server error: retried; if it persists, try later",
         503: "Tenable service unavailable: retried; if it persists, try later"}

def call(method, path, ak, sk, log, body=None, tries=5):
    data = json.dumps(body).encode() if body is not None else None
    for i in range(1, tries + 1):
        req = urllib.request.Request(BASE + path, data=data, method=method, headers={
            "X-ApiKeys": "accessKey=%s;secretKey=%s" % (ak, sk),
            "Content-Type": "application/json", "Accept": "application/json",
            "User-Agent": "Integration/1.0 (Tenable SE; InfoPluginCollector; Build/%s)" % VERSION})
        t0 = time.time()
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                raw = r.read() or b"{}"
                log.api(method, path, r.status, time.time() - t0, len(raw), i)
                return json.loads(raw)
        except urllib.error.HTTPError as e:
            txt = e.read()[:400].decode(errors="replace").replace("\n", " ")
            log.api(method, path, e.code, time.time() - t0, len(txt), i, "response: " + txt)
            if e.code in (429, 500, 502, 503, 504) and i < tries:
                wait = int(e.headers.get("Retry-After") or 2 ** i)
                log.retries += 1; log.warn("HTTP %s on %s: retry %d/%d in %ss (%s)" % (e.code, path, i, tries - 1, wait, HINTS.get(e.code, "")))
                time.sleep(wait); continue
            log.errors += 1
            raise ExportError("HTTP %s on %s %s: %s. %s" % (e.code, method, path, txt[:200], HINTS.get(e.code, "")))
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            log.api(method, path, "NETWORK", time.time() - t0, 0, i, str(e))
            if i < tries:
                log.retries += 1; log.warn("Network error on %s: %s; retry %d/%d in %ss (check proxy/firewall to %s)" % (path, e, i, tries - 1, 2 ** i, BASE))
                time.sleep(2 ** i); continue
            log.errors += 1
            raise ExportError("Network error on %s: %s. Check internet access, proxy and firewall rules to %s" % (path, e, BASE))

def run_export(kind, body, ak, sk, log):
    uid = call("POST", "/%s/export" % kind, ak, sk, log, body)["export_uuid"]
    flt = body.get("filters", {})
    log.info("%s export %s started (%s)" % (kind, uid, ", ".join(
        ["%s=%s" % (k, v) for k, v in body.items() if k != "filters"] +
        ["filter %s=%s" % (k, (("%d values" % len(v)) if isinstance(v, list) and len(v) > 5 else v)) for k, v in flt.items()])))
    done, polls, t0 = set(), 0, time.time()
    while True:
        st = call("GET", "/%s/export/%s/status" % (kind, uid), ak, sk, log)
        polls += 1
        for c in st.get("chunks_available", []):
            if c not in done:
                done.add(c)
                rows = call("GET", "/%s/export/%s/chunks/%s" % (kind, uid, c), ak, sk, log)
                log.info("%s chunk %s: %d records" % (kind, c, len(rows)))
                for row in rows:
                    yield row
        status = st.get("status")
        if status in ("FINISHED", "CANCELLED", "ERROR"):
            if status != "FINISHED":
                raise ExportError("%s export %s ended with status %s" % (kind, uid, status))
            if set(st.get("chunks_available", [])) <= done:
                log.info("%s export %s finished: %d chunks, %d status polls, %.0fs" % (kind, uid, len(done), polls, time.time() - t0))
                return
        elif polls % 12 == 0:
            log.info("%s export %s still %s after %.0fs" % (kind, uid, status, time.time() - t0))
        time.sleep(5)

def num(x):
    try: return float(x)
    except (TypeError, ValueError): return None

# ---------------------------------------------------------------- history
def read_history():
    try:
        with open(HIST_FILE, encoding="utf-8") as f:
            h = json.load(f)
        return h if isinstance(h, list) else []
    except (OSError, ValueError):
        return []

def add_history(entry):
    h = [e for e in read_history() if e.get("id") != entry["id"] or e.get("source") != entry["source"]]
    h.append(entry)
    h = h[-300:]
    tmp = HIST_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(h, f, indent=1)
    os.replace(tmp, HIST_FILE)

# ---------------------------------------------------------------- collect
def plugin_set(opts, log):
    """The plugin IDs to request: the dashboard list, or a subset of it with --plugins."""
    allowed = set(DASHBOARD_PLUGINS)
    if not opts.get("include_product_keys"):
        allowed -= SKIP_BY_DEFAULT
    if not opts.get("plugins"):
        return allowed
    req = {int(x) for x in str(opts["plugins"]).replace(" ", "").split(",") if x}
    extra = req - set(DASHBOARD_PLUGINS)
    if extra:
        raise ExportError("Not dashboard plugins, not collected: %s. Use IDs from the dashboard catalog only." % ", ".join(map(str, sorted(extra))))
    if req & SKIP_BY_DEFAULT and not opts.get("include_product_keys"):
        log.warn("Plugin 63620 (Windows product keys) skipped; add --include-product-keys to collect it")
    return req & allowed

def collect(opts, echo=say):
    log = RunLog(echo)
    scope = "subset" if opts.get("plugins") else "dashboard"
    entry = {"id": log.id, "source": "collector", "version": VERSION, "started": log.started.isoformat(timespec="seconds"),
             "acr_min": opts.get("acr_min"), "scope": scope, "status": "running", "log": "logs/" + os.path.basename(log.path)}
    log.info("Collector %s | Python %s | %s | base %s" % (VERSION, platform.python_version(), platform.platform(), BASE))
    log.info("Options: acr_min=%s scope=%s with_tags=%s max_output=%s" % (opts.get("acr_min"), scope, opts.get("with_tags"), opts.get("max_output")))
    log.info("Plugin list: %d dashboard plugins built in (version %s); no other plugin is requested" % (len(DASHBOARD_PLUGINS), VERSION))
    try:
        ak, sk = load_keys(log)
        acr_min = float(opts["acr_min"])
        # 1. assets with ACR >= acr_min
        log.info("Step 1/2: assets export to read ACR (keeping ACR >= %g)" % acr_min)
        keep, total, no_acr, first_keys = {}, 0, 0, None
        for a in run_export("assets", {"chunk_size": 1000}, ak, sk, log):
            total += 1
            if first_keys is None:
                first_keys = sorted(a.keys()); log.info("Asset record fields: %s" % ", ".join(first_keys))
            acr = next((num(a.get(k)) for k in ACR_KEYS if a.get(k) is not None), None)
            if acr is None:
                no_acr += 1; continue
            if acr >= acr_min:
                keep[a.get("id")] = {"acr": acr, "aes": next((num(a.get(k)) for k in AES_KEYS if a.get(k) is not None), None),
                                     "tags": ["%s:%s" % (t.get("key"), t.get("value")) for t in a.get("tags") or []]}
        log.info("Assets: %d exported, %d with ACR >= %g, %d without ACR" % (total, len(keep), acr_min, no_acr))
        if total and no_acr == total:
            log.error("No asset carries an ACR field (acr_score). ACR needs Tenable One / Lumin and an API user that can see it. Fields seen: %s" % ", ".join(first_keys or []))
            raise ExportError("No ACR values in the assets export; see the log for the fields returned")
        if not keep:
            log.warn("No asset has ACR >= %g: the result will be empty. Try a lower --acr-min." % acr_min)
        # 2. Info findings, only for the plugins the dashboard uses
        ids = plugin_set(opts, log)
        flt = {"severity": ["info"], "state": ["open", "reopened"], "plugin_id": sorted(ids)}
        log.info("Step 2/2: vulnerability export, severity Info, %d dashboard plugins" % len(ids))
        out, meta, maxo, seen, dropped, outside = [], {}, int(opts.get("max_output") or 20000), 0, 0, 0
        for v in run_export("vulns", {"num_assets": 500, "filters": flt}, ak, sk, log):
            seen += 1
            pl, asset, port = v.get("plugin", {}), v.get("asset", {}), v.get("port", {})
            pid, aid = pl.get("id"), asset.get("uuid")
            if pid not in ids:  # defensive: never keep a plugin the dashboard does not use
                outside += 1; continue
            if aid not in keep:
                dropped += 1; continue
            if pid not in meta:
                meta[pid] = {"n": pl.get("name"), "f": pl.get("family"), "syn": pl.get("synopsis"), "sol": pl.get("solution")}
            o = v.get("output") or ""
            ip = asset.get("ipv4") or ""
            k = keep[aid]
            f = {"p": pid, "h": asset.get("hostname") or asset.get("fqdn") or ip, "ip": ip, "aid": aid,
                 "os": (asset.get("operating_system") or [""])[0], "port": port.get("port"), "proto": port.get("protocol"),
                 "ls": (v.get("last_found") or "")[:10], "o": o[:maxo], "t": int(len(o) > maxo), "acr": k["acr"], "aes": k["aes"]}
            if opts.get("with_tags", True):
                f["tags"] = k["tags"]
            out.append(f)
        log.info("Findings: %d exported, %d kept (ACR >= %g), %d dropped (ACR below or missing)" % (seen, len(out), acr_min, dropped))
        if outside:
            log.warn("%d findings for plugins outside the dashboard list were returned by the API and discarded" % outside)
        now = datetime.now(timezone.utc)
        doc = {"generated": now.strftime("%Y-%m-%d %H:%M UTC"), "source": "vm-export", "acr_min": acr_min, "scope": scope,
               "assets_in_scope": len(keep), "note": "Open Info findings from the Tenable VM export API, assets with ACR >= %g" % acr_min,
               "plugins": meta, "findings": out}
        out_path = opts.get("out") or OUT_FILE
        with open(out_path, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, separators=(",", ":"))
        os.makedirs(SNAP_DIR, exist_ok=True)
        with open(os.path.join(SNAP_DIR, "info_findings_%s.json" % log.id), "w", encoding="utf-8") as fh:
            json.dump(doc, fh, separators=(",", ":"))
        entry.update(status="success", assets_total=total, assets_in_scope=len(keep), assets_no_acr=no_acr,
                     findings=len(out), plugins=len(meta), assets_with_findings=len({x["aid"] for x in out}))
        log.info("Wrote %s: %d findings, %d plugins, %d assets" % (out_path, len(out), len(meta), entry["assets_with_findings"]))
        return doc
    except ExportError as e:
        entry.update(status="failed", error=str(e)); log.error(str(e)); raise
    except Exception as e:
        entry.update(status="failed", error="%s: %s" % (type(e).__name__, e)); log.error("Unexpected %s: %s" % (type(e).__name__, e)); raise
    finally:
        fin = datetime.now(timezone.utc)
        entry.update(finished=fin.isoformat(timespec="seconds"), duration_s=round((fin - log.started).total_seconds()),
                     api_calls=log.calls, api_errors=log.errors, retries=log.retries)
        log.info("Run %s: %s | %d API calls, %d errors, %d retries | log %s" % (entry["status"], log.id, log.calls, log.errors, log.retries, log.path))
        log.close()
        try: add_history(entry)
        except OSError as e: echo("Could not update run_history.json: %s" % e)

# ---------------------------------------------------------------- local server
STATE = {"running": False, "log": [], "error": None, "finished": None}
LOG_NAME = re.compile(r"^collect_\d{8}_\d{6}(_\d+)?\.log$")
CSV_NAME = re.compile(r"^info_[a-z0-9_-]{1,150}\.csv$")

def serve(opts, port):
    if not os.path.exists(DASH_FILE):
        sys.exit("dashboard.html not found next to this script. Copy the dashboard file Claude built into %s." % HERE)

    def worker(o):
        STATE.update(running=True, log=[], error=None)
        try:
            collect(o, echo=lambda m: (STATE["log"].append(m), say(m)))
            STATE["finished"] = datetime.now(timezone.utc).isoformat()
        except Exception as e:
            STATE["error"] = str(e)
        finally:
            STATE["running"] = False

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def send(self, code, body, ctype="application/json"):
            b = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(code); self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store"); self.send_header("Content-Length", str(len(b)))
            self.end_headers(); self.wfile.write(b)
        def local(self):
            return (self.headers.get("Host") or "").split(":")[0] in ("127.0.0.1", "localhost")
        def do_GET(self):
            if not self.local(): return self.send(403, {"error": "local only"})
            path = self.path.split("?")[0]
            if path in ("/", "/dashboard.html"):
                with open(DASH_FILE, "rb") as f: return self.send(200, f.read(), "text/html; charset=utf-8")
            if path == "/api/data":
                if not os.path.exists(OUT_FILE): return self.send(404, {"error": "no info_findings.json yet"})
                with open(OUT_FILE, "rb") as f: return self.send(200, f.read())
            if path == "/api/history":
                return self.send(200, read_history())
            if path.startswith("/api/logs/"):
                name = path.rsplit("/", 1)[1]
                p = os.path.join(LOG_DIR, name)
                if not LOG_NAME.match(name) or not os.path.exists(p): return self.send(404, {"error": "log not found"})
                with open(p, "rb") as f: return self.send(200, f.read(), "text/plain; charset=utf-8")
            if path == "/api/status":
                return self.send(200, {"running": STATE["running"], "error": STATE["error"], "finished": STATE["finished"],
                                       "log": STATE["log"][-10:], "acr_min": opts.get("acr_min")})
            self.send(404, {"error": "not found"})
        def do_POST(self):
            if not self.local(): return self.send(403, {"error": "local only"})
            if self.path not in ("/api/refresh", "/api/export"): return self.send(404, {"error": "not found"})
            if self.headers.get("X-Requested-By") != "info-dashboard": return self.send(403, {"error": "bad origin"})
            if self.path == "/api/export":
                n = int(self.headers.get("Content-Length") or 0)
                if n > 300 * 1024 * 1024: return self.send(413, {"error": "export too large"})
                try:
                    body = json.loads(self.rfile.read(n) or b"{}")
                    name, data = str(body.get("name", "")), body.get("csv")
                except ValueError:
                    return self.send(400, {"error": "bad request"})
                if not CSV_NAME.match(name) or not isinstance(data, str):
                    return self.send(400, {"error": "invalid file name"})
                os.makedirs(EXPORT_DIR, exist_ok=True)
                dest = os.path.join(EXPORT_DIR, name)
                with open(dest, "w", encoding="utf-8", newline="") as f:
                    f.write(data)
                say("CSV export saved: %s" % dest)
                return self.send(200, {"saved": True, "path": dest})
            if STATE["running"]: return self.send(409, {"error": "already running"})
            try:
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n) or b"{}") if n else {}
                acr = float(body.get("acr_min", opts.get("acr_min")))
                if not 0 <= acr <= 10: raise ValueError
            except (ValueError, TypeError):
                return self.send(400, {"error": "acr_min must be a number from 0 to 10"})
            o = dict(opts, acr_min=acr); opts["acr_min"] = acr
            threading.Thread(target=worker, args=(o,), daemon=True).start()
            self.send(202, {"started": True, "acr_min": acr})

    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    url = "http://127.0.0.1:%d/" % port
    say("Dashboard at %s  (Ctrl+C to stop). Refresh in the page re-runs the export (ACR >= %g)." % (url, opts["acr_min"]))
    try: webbrowser.open(url)
    except Exception: pass
    try: srv.serve_forever()
    except KeyboardInterrupt: say("Stopped.")

def ask_acr():
    if not sys.stdin.isatty():
        sys.exit("Pass --acr-min N (0-10): only assets with ACR >= N are collected.")
    while True:
        v = input("Collect Info findings for assets with ACR greater than or equal to (0-10): ").strip()
        try:
            n = float(v)
            if 0 <= n <= 10: return n
        except ValueError:
            pass
        print("Enter a number from 0 to 10.")

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--acr-min", type=float, help="only assets with ACR >= this value (0-10); asked if missing")
    ap.add_argument("--out", help="output file (default: info_findings.json next to this script)")
    ap.add_argument("--plugins", help="comma-separated subset of the dashboard plugin IDs (default: all 200 dashboard plugins)")
    ap.add_argument("--no-tags", dest="with_tags", action="store_false", help="leave asset tags out of the output")
    ap.add_argument("--with-tags", dest="with_tags", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--max-output", type=int, default=20000, help="cut each plugin output at N characters")
    ap.add_argument("--include-product-keys", action="store_true", help="include plugin 63620 (Windows product keys)")
    ap.add_argument("--serve", nargs="?", const=8765, type=int, metavar="PORT", help="serve dashboard.html locally with a live Refresh button")
    ap.set_defaults(with_tags=True)
    a = ap.parse_args()
    if a.acr_min is None:
        a.acr_min = ask_acr()
    if not 0 <= a.acr_min <= 10:
        sys.exit("--acr-min must be from 0 to 10")
    opts = vars(a)
    try:
        if a.serve:
            load_keys()
            return serve(opts, a.serve)
        collect(opts)
    except ExportError as e:
        sys.exit("FAILED: %s\nSee the execution log in %s" % (e, LOG_DIR))

if __name__ == "__main__":
    main()
