#!/usr/bin/env python3
"""savant-audit — one-shot, whole-codebase security audit with SubQ Savant.

Packs an entire repository into ONE request to SubQ Savant (4M-token context),
no chunking, no RAG, no embeddings, and asks for a security audit with
file:line findings. The point: vulnerabilities whose exploit chain spans many
files are invisible to retrieval, but visible when the model sees everything
at once.

Usage:
    export SUBQ_API_KEY=...            # from https://console.subq.ai
    python3 savant_audit.py ./my-repo --out report.md
    python3 savant_audit.py ./my-repo --dry-run        # pack + measure only
    python3 savant_audit.py ./my-repo --pack-only packed.txt

Stdlib only. Model: subq-savant-1.4 via https://api.subq.ai/v1 (OpenAI-compatible).
"""
import argparse
import json
import os
import sys
import time
import urllib.request
import urllib.error

API_BASE = os.environ.get("SUBQ_API_BASE", "https://api.subq.ai/v1")
MODEL = os.environ.get("SUBQ_MODEL", "subq-savant-1.4")

SOURCE_EXTS = {
    ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".java", ".py", ".js", ".ts",
    ".tsx", ".jsx", ".go", ".rs", ".rb", ".php", ".swift", ".kt", ".scala",
    ".sh", ".pl", ".pm", ".lua", ".hs", ".ml", ".clj", ".ex", ".erl",
}
SKIP_DIRS = {
    ".git", "node_modules", "vendor", "target", "build", "dist", ".idea",
    "__pycache__", ".gradle", "testdata", "test-data", "fixtures", "fuzz",
    "corpus", "third_party", "third-party", "external", "deps",
}
MAX_FILE_BYTES = 400_000  # skip giant generated/data files


TEST_DIRS = {"test", "tests", "testing", "testsuite", "unittest", "unittests"}


def collect_files(root, production_only=False, exclude_dirs=()):
    """Walk root, return sorted list of (relpath, abspath) for source files."""
    skip = SKIP_DIRS | set(exclude_dirs) | (TEST_DIRS if production_only else set())
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in skip)
        if production_only and os.path.basename(dirpath) == "test":
            dirnames[:] = []
            continue
        for name in sorted(filenames):
            ext = os.path.splitext(name)[1].lower()
            if ext not in SOURCE_EXTS:
                continue
            ap = os.path.join(dirpath, name)
            try:
                if os.path.getsize(ap) > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            out.append((os.path.relpath(ap, root), ap))
    return out


def pack(root, files):
    """Render the whole codebase as one text blob with file markers + line numbers."""
    parts = []
    total_lines = 0
    for rel, ap in files:
        try:
            with open(ap, "r", encoding="utf-8", errors="replace") as f:
                lines = f.read().splitlines()
        except OSError:
            continue
        total_lines += len(lines)
        parts.append(f"\n===== FILE: {rel} ({len(lines)} lines) =====\n")
        parts.append("\n".join(f"{i + 1}: {line}" for i, line in enumerate(lines)))
    return "".join(parts), total_lines


def estimate_tokens(text):
    """Rough token estimate for source code (~3.6 chars/token)."""
    return int(len(text) / 3.6)


AUDIT_PROMPT = """You are a senior security auditor. Below is the COMPLETE source code of a real
software project, given to you in a single context. There is no retrieval and
no chunking: you can see every file at once. Use that. The most important
vulnerabilities are the ones whose exploit chain spans multiple files — entry
point in one file, dangerous sink in another, missing check in a third.

Audit the entire codebase for security vulnerabilities. For each finding give:
1. Title and severity (critical/high/medium/low)
2. Exact location: file path and line number(s) as numbered in the listing
3. The full exploit chain across files, citing each hop with file:line
4. Why existing checks in the code do not stop it
5. A concrete fix

Rank findings by severity, most critical first. Report at most 10 findings
and keep each one concise — depth on the worst issues beats a long list.
Do not invent code that is not in the listing.
Quote the exact lines you rely on. If a class of vulnerability is absent,
say so briefly instead of speculating.

At the end, add a section "CROSS-FILE CHAINS" listing every multi-file chain
you traced, and a section "AUDIT COVERAGE" stating how many files you
examined and which subsystems you covered.

THE CODEBASE FOLLOWS.
"""


def call_savant(prompt, api_key, timeout=1800, reasoning_effort=None):
    # Streaming is load-bearing here: a non-streaming multi-million-token
    # request sits silent while the model reasons, and the gateway closes
    # the idle connection (RemoteDisconnected after ~5 min, observed live).
    # SSE keeps bytes flowing for the whole generation.
    payload = {
        "model": MODEL,
        "messages": [{"role": "user", "content": prompt}],
        "stream": True,
        "stream_options": {"include_usage": True},
        # Reasoning is always on and counts against the completion budget;
        # a whole-codebase audit can burn ~100k tokens before the answer
        # starts (observed: one target returned empty at the default cap).
        "max_tokens": 250000,
    }
    if reasoning_effort:
        # Optional: lower effort finishes sooner on very large inputs
        # (the API drops streams that run past ~30 minutes).
        payload["reasoning_effort"] = reasoning_effort
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"{API_BASE}/chat/completions",
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )
    t0 = time.time()
    parts = []
    usage = {}
    finish_reason = None
    reasoning_chars = 0
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        for raw in resp:
            line = raw.decode("utf-8", "replace").strip()
            if not line.startswith("data:"):
                continue
            payload = line[5:].strip()
            if payload == "[DONE]":
                break
            try:
                chunk = json.loads(payload)
            except json.JSONDecodeError:
                continue
            if chunk.get("usage"):
                usage = chunk["usage"]
            for choice in chunk.get("choices", []):
                if choice.get("finish_reason"):
                    finish_reason = choice["finish_reason"]
                delta = choice.get("delta") or {}
                if delta.get("reasoning_content"):
                    reasoning_chars += len(delta["reasoning_content"])
                if delta.get("content"):
                    parts.append(delta["content"])
                # Some servers send the full message in one chunk.
                message = choice.get("message") or {}
                if message.get("content"):
                    parts.append(message["content"])
    elapsed = time.time() - t0
    print(f"stream stats: finish_reason={finish_reason} "
          f"reasoning_chars={reasoning_chars} content_chars="
          f"{sum(len(p) for p in parts)} usage={usage}", file=sys.stderr)
    return "".join(parts), usage, elapsed


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("repo", help="path to repository to audit")
    ap.add_argument("--out", default="report.md", help="report output path")
    ap.add_argument("--dry-run", action="store_true",
                    help="pack and measure only, do not call the API")
    ap.add_argument("--pack-only", metavar="FILE",
                    help="write the packed codebase to FILE and exit")
    ap.add_argument("--label", default=None,
                    help="label for the report header (default: repo dir name)")
    ap.add_argument("--production-only", action="store_true",
                    help="skip test sources (keeps the whole production codebase)")
    ap.add_argument("--exclude-dir", action="append", default=[],
                    help="extra directory name to skip (repeatable)")
    ap.add_argument("--reasoning-effort", default=None,
                    choices=["low", "medium", "high"],
                    help="optional reasoning effort (default: server default)")
    args = ap.parse_args()

    root = os.path.abspath(args.repo)
    label = args.label or os.path.basename(root.rstrip("/"))
    files = collect_files(root, production_only=args.production_only,
                          exclude_dirs=args.exclude_dir)
    packed, total_lines = pack(root, files)
    est = estimate_tokens(packed)
    print(f"[{label}] files={len(files)} lines={total_lines} "
          f"chars={len(packed)} est_tokens={est:,}", file=sys.stderr)

    if args.pack_only:
        with open(args.pack_only, "w", encoding="utf-8") as f:
            f.write(packed)
        print(f"packed codebase written to {args.pack_only}", file=sys.stderr)
        return 0
    if args.dry_run:
        return 0

    api_key = os.environ.get("SUBQ_API_KEY")
    if not api_key:
        print("ERROR: SUBQ_API_KEY not set. Get a key at https://console.subq.ai",
              file=sys.stderr)
        return 2

    prompt = AUDIT_PROMPT + packed
    print(f"[{label}] sending ONE request ({est:,} est. tokens) to {MODEL} ...",
          file=sys.stderr)
    try:
        text, usage, elapsed = call_savant(
            prompt, api_key, reasoning_effort=args.reasoning_effort)
    except urllib.error.HTTPError as e:
        print(f"ERROR: HTTP {e.code}: {e.read().decode('utf-8', 'replace')[:500]}",
              file=sys.stderr)
        return 1
    except Exception as e:  # connection dropped mid-generation, timeout, ...
        print(f"ERROR: {type(e).__name__}: {e}", file=sys.stderr)
        return 1

    prompt_tokens = usage.get("prompt_tokens", est)
    completion_tokens = usage.get("completion_tokens", 0)
    # List price: $0.10/1M input, $0.50/1M output (free during launch week).
    cost = prompt_tokens / 1e6 * 0.10 + completion_tokens / 1e6 * 0.50
    header = (
        f"# One-shot security audit: {label}\n\n"
        f"- Model: `{MODEL}` (SubQ Savant, 4M-token context)\n"
        f"- Method: entire codebase in ONE request — no chunking, no RAG\n"
        f"- Files: {len(files)} · Lines: {total_lines:,}\n"
        f"- Prompt tokens: {prompt_tokens:,} · Completion tokens: {completion_tokens:,}\n"
        f"- Latency: {elapsed:.1f}s · List-price cost: ${cost:.2f}\n\n---\n\n"
    )
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(header + text + "\n")
    print(f"[{label}] done in {elapsed:.1f}s, prompt_tokens={prompt_tokens:,}, "
          f"report -> {args.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
