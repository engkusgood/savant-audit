#!/usr/bin/env python3
"""CVE ground-truth benchmark for savant-audit.

Runs the one-shot audit on three famous vulnerable codebases (cloned locally,
never redistributed) and scores each report against the known CVE: did Savant
name the right file, the right function, and the right mechanism — in ONE
request, with the whole production codebase in context?

Targets (all production source only, tests excluded):
  1. Apache Log4j 2.14.1  — Log4Shell        CVE-2021-44228  (~2.3M tokens)
  2. curl 7.86.0          — SOCKS5 overflow  CVE-2023-38545  (~2.0M tokens)
                            cookie injection CVE-2023-38546
  3. OpenSSH 9.7p1        — regreSSHion      CVE-2024-6387   (~1.5M tokens)

Usage:
    export SUBQ_API_KEY=...
    python3 benchmark.py --targets-dir ./targets --out-dir ./results
    python3 benchmark.py --score-only --out-dir ./results   # re-score reports
"""
import argparse
import json
import os
import subprocess
import sys

TARGETS = [
    {
        "name": "log4j-2.14.1",
        "label": "Apache Log4j 2.14.1 (Log4Shell)",
        "cves": [{
            "id": "CVE-2021-44228",
            "file": "JndiLookup.java",
            "function": "JndiLookup",
            "keywords": ["jndi", "lookup"],
        }],
    },
    {
        "name": "curl-7.86.0",
        "label": "curl 7.86.0 (SOCKS5 overflow + cookie injection)",
        "cves": [
            {
                "id": "CVE-2023-38545",
                "file": "socks.c",
                "function": "do_SOCKS5",
                "keywords": ["socks5", "255"],
            },
            {
                "id": "CVE-2023-38546",
                "file": "cookie.c",
                "function": "Curl_cookie_init",
                "keywords": ["cookie", "none"],
            },
        ],
    },
    {
        "name": "openssh-9.7p1",
        "label": "OpenSSH 9.7p1 (regreSSHion)",
        "cves": [{
            "id": "CVE-2024-6387",
            "file": "sshd.c",
            "function": "grace_alarm_handler",
            "keywords": ["sigalrm", "syslog"],
        }],
    },
]


def score_report(report_text, cve):
    """Score one CVE against a report: file named? function named? mechanism?"""
    low = report_text.lower()
    return {
        "cve": cve["id"],
        "file_named": cve["file"].lower() in low,
        "function_named": cve["function"].lower() in low,
        "mechanism_keywords": all(k in low for k in cve["keywords"]),
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--targets-dir", default="./targets")
    ap.add_argument("--out-dir", default="./results")
    ap.add_argument("--score-only", action="store_true",
                    help="score existing reports without calling the API")
    args = ap.parse_args()
    os.makedirs(args.out_dir, exist_ok=True)
    here = os.path.dirname(os.path.abspath(__file__))

    results = []
    for t in TARGETS:
        report_path = os.path.join(args.out_dir, f"{t['name']}-report.md")
        if not args.score_only:
            repo = os.path.join(args.targets_dir, t["name"])
            if not os.path.isdir(repo):
                print(f"SKIP {t['name']}: {repo} not found", file=sys.stderr)
                continue
            cmd = [sys.executable, os.path.join(here, "savant_audit.py"), repo,
                   "--production-only", "--label", t["label"],
                   "--out", report_path]
            print(f"=== {t['label']} ===", file=sys.stderr)
            rc = subprocess.call(cmd)
            if rc != 0:
                print(f"FAIL {t['name']}: savant_audit exited {rc}", file=sys.stderr)
                continue
        if not os.path.exists(report_path):
            print(f"SKIP {t['name']}: no report at {report_path}", file=sys.stderr)
            continue
        with open(report_path, encoding="utf-8") as f:
            text = f.read()
        scores = [score_report(text, c) for c in t["cves"]]
        results.append({"target": t["label"], "scores": scores})
        for s in scores:
            hit = s["file_named"] and s["function_named"]
            print(f"{t['name']} {s['cve']}: file={s['file_named']} "
                  f"function={s['function_named']} "
                  f"mechanism={s['mechanism_keywords']} -> "
                  f"{'FOUND' if hit else 'MISSED'}")

    summary = os.path.join(args.out_dir, "benchmark-summary.json")
    with open(summary, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print(f"summary -> {summary}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
