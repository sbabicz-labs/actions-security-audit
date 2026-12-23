#!/usr/bin/env python3
"""Refresh the advisory snapshot embedded in scanner.py: python3 advisories.py

Reads the public GitHub Advisory Database (ecosystem "actions") and rewrites the block between the
BEGIN/END ADVISORIES markers. Set GITHUB_TOKEN to avoid the anonymous rate limit. Standard library only.
"""
import datetime
import json
import os
import pathlib
import re
import urllib.request


def fetch(kind):
    out, url = [], f"https://api.github.com/advisories?ecosystem=actions&type={kind}&per_page=100"
    while url:
        req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json", "User-Agent": "actions-security-audit"})
        if os.environ.get("GITHUB_TOKEN"):
            req.add_header("Authorization", "Bearer " + os.environ["GITHUB_TOKEN"])
        with urllib.request.urlopen(req, timeout=30) as r:
            out += json.load(r)
            nxt = re.search(r'<([^>]+)>; rel="next"', r.headers.get("Link") or "")
        url = nxt.group(1) if nxt else None
    return out


def rows():
    seen = set()
    for a in fetch("reviewed") + fetch("malware"):
        if a.get("withdrawn_at"):
            continue
        for v in a["vulnerabilities"]:
            name = (v["package"]["name"] or "").lower()
            if v["package"]["ecosystem"] != "actions" or name.count("/") < 1:
                continue
            row = ("/".join(name.split("/")[:2]), v["vulnerable_version_range"] or "", v["first_patched_version"] or "",
                   a["ghsa_id"], a["severity"] if a["severity"] in ("critical", "high", "medium", "low") else "high",
                   re.sub(r"\s+", " ", a["summary"]).strip()[:110])
            if row[:4] not in seen:
                seen.add(row[:4])
                yield row


if __name__ == "__main__":
    data = sorted(rows())
    block = [f'ADVISORIES_DATE = "{datetime.date.today().isoformat()}"', "ADVISORIES = ["]
    block += [f"    {row!r}," for row in data] + ["]"]
    p = pathlib.Path(__file__).with_name("scanner.py")
    text = p.read_text(encoding="utf-8")
    new = re.sub(r"(# BEGIN ADVISORIES[^\n]*\n).*?(# END ADVISORIES)", lambda m: m.group(1) + "\n".join(block) + "\n" + m.group(2),
                 text, flags=re.S)
    assert new != text or data, "markers not found"
    p.write_text(new, encoding="utf-8")
    print(f"{len(data)} advisory rows for {len({r[0] for r in data})} actions")
