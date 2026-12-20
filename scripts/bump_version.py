#!/usr/bin/env python3
"""Bump the skill version everywhere and move [Unreleased] into a dated release.

Usage: python scripts/bump_version.py <major|minor|patch> "one-line summary" [--status Released]

Updates VERSION, SKILL.md (metadata.version) and listing.yaml (version), then adds a row to the
CHANGELOG release table with the collector version (VERSION in scripts/collect_info_findings.py).
"""
import datetime
import pathlib
import re
import sys

root = pathlib.Path(__file__).resolve().parent.parent
kind, summary = sys.argv[1], sys.argv[2]
status = sys.argv[sys.argv.index("--status") + 1] if "--status" in sys.argv else "Released"

old = (root / "VERSION").read_text().strip()
ma, mi, pa = map(int, old.split("."))
new = {"major": f"{ma+1}.0.0", "minor": f"{ma}.{mi+1}.0", "patch": f"{ma}.{mi}.{pa+1}"}[kind]
today = datetime.date.today().isoformat()

(root / "VERSION").write_text(new + "\n")
for f, pat in (("SKILL.md", r'(\n  version: ")[^"]+(")'), ("listing.yaml", r'(\nversion: ")[^"]+(")')):
    p = root / f
    p.write_text(re.sub(pat, rf"\g<1>{new}\g<2>", p.read_text(), count=1))

collector = re.search(r'^VERSION = "([^"]+)"', (root / "scripts/collect_info_findings.py").read_text(), re.M).group(1)
cl = root / "CHANGELOG.md"
t = cl.read_text()
head = "|---------|------|-----------|--------|---------|\n"
t = t.replace(head, f"{head}| {new} | {today} | {collector} | {status} | {summary} |\n", 1)
unrel = re.search(r"## \[Unreleased\]\n(.*?)\n---\n", t, re.S)
lines, out = unrel.group(1).strip().splitlines(), []
for i, line in enumerate(lines):  # drop empty section headers
    if line.startswith("### ") and (i + 1 == len(lines) or lines[i + 1].startswith("### ") or not lines[i + 1].strip()):
        continue
    out.append(line)
entry = f"## [{new}] — {today}\n\n" + ("\n".join(out) or f"- {summary}") + "\n\n"
t = t.replace(unrel.group(0), "## [Unreleased]\n\n### Added\n### Changed\n### Fixed\n\n---\n\n" + entry, 1)
cl.write_text(t)
print(f"{old} -> {new}  (collector {collector})")
