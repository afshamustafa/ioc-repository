#!/usr/bin/env python3
"""
IOC Formatter & GitHub Committer
- Classifies IOCs into: ip, domain, url, hash_sha256, hash_sha1, hash_md5
- Outputs a structured CSV
- Commits the CSV directly to a GitHub repository
Security hardened: env-based secrets, input sanitization, timeouts, least-privilege guidance.
"""

import re
import csv
import base64
import argparse
import sys
import os
import ipaddress
from io import StringIO
from datetime import date
from collections import Counter

# ── Config (loaded from environment variables) ────────────────────────────────
# Set these in your shell or a .env file — never hardcode secrets in source.
#
#   export GITHUB_TOKEN="ghp_yourtoken"
#   export GITHUB_REPO="yourname/yourrepo"
#   export GITHUB_FILEPATH="iocs/indicators.csv"   # optional
#
GITHUB_TOKEN    = os.environ.get("GITHUB_TOKEN", "")
GITHUB_REPO     = os.environ.get("GITHUB_REPO", "")
GITHUB_FILEPATH = os.environ.get("GITHUB_FILEPATH", "iocs/indicators.csv")
# ─────────────────────────────────────────────────────────────────────────────

try:
    import requests
except ImportError:
    sys.exit("Missing dependency: run:  pip install requests")

# Characters that trigger formula injection in spreadsheet apps
FORMULA_CHARS = ('=', '+', '-', '@', '\t', '\r', '\n')
MAX_LINE_LENGTH = 2048


# ── Classification ────────────────────────────────────────────────────────────

def classify(value):
    v = value.strip()
    if re.match(r'^https?://', v, re.I):
        return "url"
    # Use ipaddress module for strict IPv4 validation
    try:
        ipaddress.IPv4Address(v)
        return "ip"
    except ValueError:
        pass
    if re.match(r'^[a-f0-9]{64}$', v, re.I):
        return "hash_sha256"
    if re.match(r'^[a-f0-9]{40}$', v, re.I):
        return "hash_sha1"
    if re.match(r'^[a-f0-9]{32}$', v, re.I):
        return "hash_md5"
    if re.match(r'^([a-z0-9\-]+\.)+[a-z]{2,}$', v, re.I):
        return "domain"
    return None


def sanitize(value):
    """Prevent CSV formula injection by prefixing dangerous leading characters."""
    value = value.strip()
    if value.startswith(FORMULA_CHARS):
        value = "'" + value
    return value


def parse_line(line):
    # Drop lines that are too long (ReDoS / memory protection)
    if len(line) > MAX_LINE_LENGTH:
        return None
    line = re.sub(r'^[-*•]\s*', '', line.strip())
    if not line:
        return None
    if ',' in line:
        value, _, label = line.partition(',')
        value = value.strip()
        label = label.strip() or "public"
    else:
        value = line.strip()
        label = "public"
    cat = classify(value)
    return {"category": cat, "value": sanitize(value), "label": sanitize(label)}


# ── CSV Builder ───────────────────────────────────────────────────────────────

def build_csv(rows, source_file=None):
    buf = StringIO()
    w = csv.writer(buf, quoting=csv.QUOTE_ALL)
    # Metadata row for traceability
    w.writerow(["category", "value", "label"])
    for r in rows:
        w.writerow([r["category"], r["value"], r["label"]])
    w.writerow(["//""# generated", date.today().isoformat(), source_file or "stdin"])
    return buf.getvalue()


# ── GitHub Commit ─────────────────────────────────────────────────────────────

def commit_to_github(token, repo, file_path, csv_content):
    api = f"https://api.github.com/repos/{repo}/contents/{file_path}"
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }

    print(f"   → Repo      : {repo}")
    print(f"   → File path : {file_path}")
    print(f"   → Token     : [set]")

    # Verify token identity
    me = requests.get("https://api.github.com/user", headers=headers, timeout=15)
    if me.status_code != 200:
        raise Exception(f"Token invalid or no access. Status: {me.status_code} — {me.text}")
    print(f"   → Authenticated as: {me.json().get('login')}")

    # Check if file already exists (need SHA for update)
    sha = None
    r = requests.get(api, headers=headers, timeout=15)
    if r.status_code == 200:
        sha = r.json().get("sha")
        print(f"   → File exists, updating (SHA: {sha[:7]})")
    elif r.status_code == 404:
        print(f"   → File does not exist, creating.")
    else:
        r.raise_for_status()

    # Encode and push
    encoded = base64.b64encode(csv_content.encode("utf-8")).decode("utf-8")
    payload = {
        "message": f"Update IOC indicators - {date.today().isoformat()}",
        "content": encoded,
    }
    if sha:
        payload["sha"] = sha

    print(f"   → Pushing commit...")
    r = requests.put(api, headers=headers, json=payload, timeout=15)
    if not r.ok:
        raise Exception(f"HTTP {r.status_code} — {r.text}")
    return r.json()["content"]["html_url"]


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Format IOCs into CSV and commit to GitHub.")
    parser.add_argument("input", nargs="?", help="Path to input file. Omit to paste interactively.")
    parser.add_argument("-o", "--output", help="Save CSV locally (e.g. indicators.csv).")
    parser.add_argument("--token",     default=None, help="GitHub PAT (overrides GITHUB_TOKEN env var).")
    parser.add_argument("--repo",      default=None, help="GitHub repo owner/repo (overrides GITHUB_REPO env var).")
    parser.add_argument("--file-path", default=None, help="File path in repo (overrides GITHUB_FILEPATH env var).")
    args = parser.parse_args()

    # ── Read input ────────────────────────────────────────────────────────────
    if args.input:
        with open(args.input, "r", encoding="utf-8") as f:
            lines = f.readlines()
        source_file = args.input
    else:
        print("Paste IOCs below (press Enter twice when done):\n")
        lines = []
        while True:
            try:
                line = input()
                if line.strip() == "" and lines and lines[-1].strip() == "":
                    break
                lines.append(line)
            except EOFError:
                break
        source_file = None

    # ── Parse ─────────────────────────────────────────────────────────────────
    rows, skipped = [], []
    for line in lines:
        parsed = parse_line(line)
        if not parsed:
            continue
        if parsed["category"]:
            rows.append(parsed)
        else:
            skipped.append(parsed["value"])

    if not rows:
        print("No valid IOCs found.")
        sys.exit(1)

    # ── Summary ───────────────────────────────────────────────────────────────
    counts = Counter(r["category"] for r in rows)
    print(f"\n✅ Parsed {len(rows)} IOCs:")
    for cat, n in sorted(counts.items()):
        print(f"   {cat:<15} {n}")
    if skipped:
        print(f"\n⚠️  Skipped {len(skipped)} unrecognized entries:")
        for s in skipped:
            print(f"   {s}")

    # ── Build CSV ─────────────────────────────────────────────────────────────
    csv_content = build_csv(rows, source_file)
    print(f"\n── CSV Preview ──────────────────────────────")
    print(csv_content.strip())
    print("─────────────────────────────────────────────")

    # ── Save locally ──────────────────────────────────────────────────────────
    if args.output:
        with open(args.output, "w", encoding="utf-8", newline="") as f:
            f.write(csv_content)
        print(f"\n💾 Saved to: {args.output}")

    # ── Resolve GitHub config (CLI flag > env var) ────────────────────────────
    token     = args.token     or GITHUB_TOKEN
    repo      = args.repo      or GITHUB_REPO
    file_path = args.file_path or GITHUB_FILEPATH

    if not token:
        print("\n❌ GITHUB_TOKEN not set. Run: export GITHUB_TOKEN='ghp_yourtoken'")
        return
    if not repo:
        print("\n❌ GITHUB_REPO not set. Run: export GITHUB_REPO='owner/repo'")
        return

    print(f"\n🐙 Committing to GitHub: {repo}/{file_path} ...")
    try:
        url = commit_to_github(token, repo, file_path, csv_content)
        print(f"\n✅ Committed successfully!\n   {url}")
    except requests.HTTPError as e:
        print(f"\n❌ GitHub error: {e.response.status_code} — {e.response.text}")
    except Exception as e:
        print(f"\n❌ Error: {e}")


if __name__ == "__main__":
    main()
