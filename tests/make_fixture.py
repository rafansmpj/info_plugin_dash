#!/usr/bin/env python3
"""Write a synthetic tenant for the offline test. No Tenable access needed.

Usage: python make_fixture.py OUTDIR

Writes, in the same formats the real sources produce:
  OUTDIR/assets/page_0.txt     tenable_one_search_assets text (assets with ACR >= 8)
  OUTDIR/counts.txt            vm_explorer_list_vulnerabilities(severity="info") text
  OUTDIR/outputs/<P>.txt       vm_explorer_get_vulnerability_outputs text (in-scope and out-of-scope samples)
  OUTDIR/info_findings.json    collector output (collect_info_findings.py --acr-min 8)
  OUTDIR/run_history.json      two earlier collector runs
  OUTDIR/expect.json           numbers check.py asserts
All host names, IPs and IDs are invented.
"""
import json
import os
import random
import sys
import uuid

out = sys.argv[1]
os.makedirs(os.path.join(out, "assets"), exist_ok=True)
os.makedirs(os.path.join(out, "outputs"), exist_ok=True)
rnd = random.Random(11)
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
cat = json.load(open(os.path.join(ROOT, "references", "catalog.json"), encoding="utf-8"))


def aid():
    return str(uuid.UUID(int=rnd.getrandbits(128)))


# ---- assets: (name, kind, acr, aes) ------------------------------------------------------------------
KINDS = (["win"] * 14) + (["linux"] * 10) + (["net"] * 6) + (["ot"] * 4)
assets = []
for i, k in enumerate(KINDS):
    name = {"win": "win-srv-%02d.corp.example", "linux": "lnx-app-%02d.corp.example",
            "net": "edge-fw-%02d.corp.example", "ot": "plc-%02d.ot.example"}[k] % (i + 1)
    assets.append({"aid": aid(), "h": name, "ip": "10.20.%d.%d" % (KINDS.index(k), i + 10), "kind": k,
                   "acr": rnd.choice([8, 8, 9, 9, 10]), "aes": rnd.randint(40, 960),
                   "os": {"win": "Microsoft Windows Server 2019 Standard", "linux": "Linux Kernel 5.14 on Rocky Linux 9",
                          "net": "Cisco ASA 9.8", "ot": "Siemens S7-1500"}[k]})
assets.sort(key=lambda a: -a["aes"])
OUT_OF_SCOPE = [{"aid": aid(), "h": "lab-host-%02d.corp.example" % i, "ip": "10.99.0.%d" % i} for i in range(1, 8)]

with open(os.path.join(out, "assets", "page_0.txt"), "w", encoding="utf-8") as f:
    f.write("Found %d assets (total: %d, offset: 0, limit: 1000):\n\n" % (len(assets), len(assets)))
    for a in assets:
        f.write("- ID: %s\n  Name: %s\n  Class: DEVICE | AES: %d | ACR: %d\n" % (a["aid"], a["h"], a["aes"], a["acr"]))
    f.write("\nSorted by: aes (desc)\n")

# ---- plugin outputs per asset kind (formats follow real Nessus output) ----------------------------------
SSLV2 = "\nNessus attempted the following SSLv2 connection(s) as part of this scan: \n\nPlugin ID: 42476\nTimestamp: 2026-12-18 20:14:36\nPort: 22\n"
CRED_FAIL = ("\nNessus was unable to log into the following host for which\ncredentials have been provided :\n\n"
             "  Protocol        : SMB\n  Port            : 445\n  Failure details :\n\n  - User : svc_scan\n\n"
             "    - Plugin      : smb_login.nasl\n      Plugin ID   : 10394\n      Plugin Name : Microsoft Windows SMB Log In Possible\n"
             "      Message     : SMB2 authentication : smb2_session_setup() failed.\n")
CRED_FAIL_SSH = ("\nNessus was unable to log into the following host for which\ncredentials have been provided :\n\n"
                 "  Protocol        : SSH\n  Port            : 22\n  Failure details :\n\n  - User : svc_scan\n\n"
                 "    - Plugin      : ssh_get_info.nasl\n      Plugin ID   : 12634\n"
                 "      Plugin Name : Authenticated Check : OS Name and Installed Package Enumeration\n"
                 "      Message     : \nFailed to authenticate using the supplied credentials.\n")
PATCH_FAIL = ("\nThe following service errors were logged :\n\n  - Plugin      : ssh_get_info2.nasl\n    Plugin ID   : 97993\n"
              "    Plugin Name : OS Identification and Installed Software Enumeration over SSH v2 (Using New SSH Library)\n"
              "    Protocol    : SSH\n    Message     : \nUnable to login to remote host with supplied credential sets.\n"
              "Errors:\n  - No supplied credential sets succeeded on any of the ssh ports\n")
CERT_OLD = ("Subject Name: \n\nCommon Name: %s\n\nIssuer Name: \n\nCommon Name: %s\n\nSerial Number: 6E 7A 92 85 \n\n"
            "Version: 3\n\nSignature Algorithm: SHA-1 With RSA Encryption\n\nNot Valid Before: Mar 10 07:00:06 2024 GMT\n"
            "Not Valid After: Sep 09 07:00:06 2025 GMT\n\nPublic Key Info: \n\nAlgorithm: RSA Encryption\nKey Length: 1024 bits\n")
CERT_OK = ("Subject Name: \n\nCommon Name: %s\n\nIssuer Name: \n\nCommon Name: Example Issuing CA 02\n\nSerial Number: 24 76 38 1E \n\n"
           "Version: 3\n\nSignature Algorithm: SHA-256 With RSA Encryption\n\nNot Valid Before: May 22 11:45:03 2026 GMT\n"
           "Not Valid After: May 21 11:45:03 2028 GMT\n\nPublic Key Info: \n\nAlgorithm: RSA Encryption\nKey Length: 2048 bits\n")
HMAC = ("\nThe following client-to-server SHA-1 Hash-based Message Authentication Code (HMAC) algorithms are supported : \n\n"
        "  hmac-sha1\n  hmac-sha1-etm@openssh.com\n\nThe following server-to-client SHA-1 Hash-based Message Authentication Code (HMAC) algorithms are supported : \n\n"
        "  hmac-sha1\n  hmac-sha1-etm@openssh.com\n")
SCANINFO = ("Information about this scan : \n\nNessus version : 10.12.2\nPlugin feed version : 202612180618\nScan type : Normal\n"
            "Scan name : Datacenter - Full Scan\nScan policy used : Advanced Network Scan\nScanner IP : 10.20.0.5\n"
            "Port scanner(s) : netstat \nPort range : 1-65535\nThorough tests : yes\nCredentialed checks : %s\n")
HTTP_METHODS = ("\nBased on tests of each method : \n\n  - HTTP methods ACL CHECKOUT COPY DELETE GET HEAD LOCK MERGE \n"
                "    MKACTIVITY MKCOL MOVE NOTIFY OPTIONS PATCH POST PROPFIND \n    PROPPATCH PUT REPORT SEARCH SUBSCRIBE TRACE UNLOCK UNSUBSCRIBE \n"
                "    are allowed on : \n\n    /\n")
PATCH_REPORT = ("\n\n. You need to take the following action :\n\n[ OpenSSH < 9.8 RCE (201194) ]\n\n"
                "+ Action to take : Upgrade to OpenSSH version 9.8 or later.\n\n+ Impact : Taking this action will resolve the following 3 different vulnerabilities :\n"
                "CVE-2023-51385, CVE-2023-51384, CVE-2023-48795\n")


def outputs_for(a):
    """(plugin, port, output) tuples for one asset."""
    k, r = a["kind"], []
    r.append((19506, 0, SCANINFO % ("no" if rnd.random() < 0.3 else "yes, as 'svc_scan' via SSH/SMB")))
    r.append((11936, 0, "\nRemote operating system : %s\nConfidence level : 100\nMethod : SMB_OS\n" % a["os"]))
    if k in ("win", "linux", "net"):
        r.append((22964, 22 if k != "win" else 3389, "An SSH server is running on this port." if k != "win" else "A TLSv1.2 server answered on this port."))
        if rnd.random() < 0.5:
            r.append((132634, 22, SSLV2))
        if rnd.random() < 0.35:
            r.append((104410, 445 if k == "win" else 22, CRED_FAIL if k == "win" else CRED_FAIL_SSH))
        if rnd.random() < 0.3:
            r.append((21745, 0, PATCH_FAIL))
        tls = rnd.choice(["TLSv1.3/TLSv1.2", "TLSv1.0/TLSv1.1/TLSv1.2", "TLSv1.2"])
        r.append((56984, 443, "\nThis port supports %s.\n" % tls))
        if "TLSv1.1" in tls:
            r.append((121010, 443, "TLSv1.1 is enabled and the server supports at least one cipher."))
        r.append((10863, 443, (CERT_OLD % (a["h"], a["h"])) if rnd.random() < 0.4 else (CERT_OK % a["h"])))
        r.append((43111, 443, HTTP_METHODS))
        if rnd.random() < 0.3:
            r.append((66334, 0, PATCH_REPORT))
    if k in ("linux", "net"):
        r.append((149334, 22, ""))
        r.append((153588, 22, HMAC))
    if k == "win":
        if rnd.random() < 0.6:
            r.append((151440, 0, "The Microsoft Windows Print Spooler service on the remote host is enabled."))
        r.append((159929, 0, "\nLSA Protection Key \\SYSTEM\\CurrentControlSet\\Control\\Lsa\\RunAsPPL not found.\n"))
        r.append((160301, 0, "\nLLMNR Key SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient\\EnableMulticast not found.\n"))
        r.append((162174, 0, "AlwaysInstallElevated policy is not enabled under HKEY_LOCAL_MACHINE."))
        r.append((11457, 0, "\n  Max cached logons : %d\n" % rnd.choice([10, 50])))
        r.append((10902, 0, "\nThe following users are members of the 'Administrators' group :\n\n  - CORP\\Domain Admins (Group)\n  - %s\\Administrator (User)\n  - CORP\\helpdesk-ops (User)\n" % a["h"].split(".")[0].upper()))
        r.append((100871, 445, "\nThe remote host supports the following versions of SMB :\n  %s\n" % ("SMBv1\n  SMBv2" if rnd.random() < 0.3 else "SMBv2")))
        r.append((16193, 0, "\nForefront_Endpoint_Protection :\n\nA Microsoft anti-malware product is installed on the remote host : \n\n  Product name                  : Windows Defender\n  Version                       : 4.18.26060.3008\n"))
    if k == "ot":
        r.append((91, 44818, "N/A"))
        r.append((93, 102, "N/A"))
    return r


findings = []
for a in assets:
    for p, port, o in outputs_for(a):
        findings.append({"p": p, "h": a["h"], "ip": a["ip"], "aid": a["aid"], "os": a["os"], "port": port, "proto": "tcp",
                         "ls": "2026-12-19", "o": o, "t": 0, "acr": a["acr"], "aes": a["aes"],
                         "tags": ["Owner:%s" % {"win": "Windows Ops", "linux": "Linux Ops", "net": "Network", "ot": "OT Engineering"}[a["kind"]],
                                  "Environment:Production"]})
plugins = {str(p): {"n": cat["plugins"][str(p)]["n"], "f": cat["plugins"][str(p)].get("f"), "syn": None, "sol": None}
           for p in sorted({f["p"] for f in findings})}
collector = {"generated": "2026-12-20 04:04 UTC", "source": "vm-export", "acr_min": 8.0, "scope": "dashboard",
             "assets_in_scope": len(assets), "note": "Synthetic tenant for the offline test", "plugins": plugins, "findings": findings}
json.dump(collector, open(os.path.join(out, "info_findings.json"), "w", encoding="utf-8"), separators=(",", ":"))

# ---- MCP counts and samples ------------------------------------------------------------------------------
cnt = {}
for f in findings:
    cnt[f["p"]] = cnt.get(f["p"], 0) + 1
with open(os.path.join(out, "counts.txt"), "w", encoding="utf-8") as fh:
    fh.write("Found %d vulnerabilities:\n\n" % len(cnt))
    for p, c in sorted(cnt.items(), key=lambda x: -x[1]):
        fh.write("- Plugin %d: %s\n  Severity: Info | Count: %d | VPR Score: N/A\n  Family: %s\n"
                 % (p, cat["plugins"][str(p)]["n"], c * 7, cat["plugins"][str(p)].get("f") or "General"))

in_scope_samples = 0
for p in (132634, 159929, 10863, 104410, 21745):
    rows = [f for f in findings if f["p"] == p][:6]
    in_scope_samples += len(rows)
    with open(os.path.join(out, "outputs", "%d.txt" % p), "w", encoding="utf-8") as fh:
        fh.write("Plugin %d Output Data:\n\n" % p)
        n = 0
        for f in rows + [dict(h=o["h"], aid=o["aid"], ip=o["ip"], o="No output available.") for o in OUT_OF_SCOPE[:4]]:
            n += 1
            body = "\n".join("    " + line for line in (f["o"] or "No output available.").split("\n"))
            fh.write("Output %d:\n  Host: Hostname: %s, Asset ID: %s, IPv4: %s, First Seen: 2026-11-04T14:09:10.152Z, "
                     "Last Seen: 2026-12-19T19:15:37.427Z\n  Plugin Output:\n%s\n\n" % (n, f["h"], f["aid"], f["ip"], body))
        fh.write("... limited to the first 10 findings\n")

# ---- earlier collector runs --------------------------------------------------------------------------
hist = [{"id": "20261219_031938", "source": "collector", "version": "3.1", "started": "2026-12-19T03:19:38+00:00",
         "acr_min": 8.0, "scope": "dashboard", "status": "success", "log": "logs/collect_20261219_031938.log",
         "assets_total": 120, "assets_in_scope": len(assets), "assets_no_acr": 12, "findings": len(findings) - 9,
         "plugins": len(plugins), "assets_with_findings": len(assets), "finished": "2026-12-19T03:23:38+00:00",
         "duration_s": 240, "api_calls": 48, "api_errors": 0, "retries": 0},
        {"id": "20261220_040001", "source": "collector", "version": "3.2", "started": "2026-12-20T04:00:01+00:00",
         "acr_min": 8.0, "scope": "dashboard", "status": "success", "log": "logs/collect_20261220_040001.log",
         "assets_total": 120, "assets_in_scope": len(assets), "assets_no_acr": 12, "findings": len(findings),
         "plugins": len(plugins), "assets_with_findings": len(assets), "finished": "2026-12-20T04:04:16+00:00",
         "duration_s": 254, "api_calls": 51, "api_errors": 0, "retries": 1}]
json.dump(hist, open(os.path.join(out, "run_history.json"), "w", encoding="utf-8"), indent=1)

json.dump({"assets": len(assets), "findings": len(findings), "plugins": len(plugins), "count_plugins": len(cnt),
           "in_scope_samples": in_scope_samples, "sample_plugins": 5, "history_collector": 2},
          open(os.path.join(out, "expect.json"), "w"), indent=1)
print("fixture: %d assets, %d findings, %d plugins -> %s" % (len(assets), len(findings), len(plugins), out))
