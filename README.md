# savant-audit — one-shot, whole-codebase security audit with SubQ Savant

**Feed an entire production codebase to SubQ Savant in ONE request — no
chunking, no RAG, no embeddings — and get a security audit with file:line
findings and cross-file exploit chains.**

Built for the [SubQ Contextmaxxing Competition](https://subq.ai/contextmax).

## Why one request?

Retrieval-based code chat structurally cannot see vulnerabilities whose
exploit chain spans many files: the entry point is in one file, the missing
check in a second, the dangerous sink in a third. A retriever fetches chunks
that *look like the question*; the chain is exactly what it cuts.

SubQ Savant reads up to **4M tokens in one request**. That is enough for the
entire production source of most real projects. So instead of retrieving,
we pack everything — every source file, with line numbers — into a single
prompt and ask for an audit that traces chains across files.

## How Savant is used

- Model: `subq-savant-1.4` via the SubQ API (`https://api.subq.ai/v1`,
  OpenAI-compatible chat completions).
- `savant_audit.py` walks a repo, packs all production source files
  (tests/fixtures/binaries excluded) into one text blob with
  `===== FILE: path =====` markers and per-line numbers, and sends it as a
  **single user message** with an audit prompt that demands: severity-ranked
  findings, exact file:line, the full cross-file exploit chain with a
  citation per hop, why existing checks don't stop it, and a concrete fix.
- The report header records prompt/completion tokens, latency, and
  list-price cost ($0.10/1M input, $0.50/1M output — free during launch week).

## The benchmark: can it find famous CVEs, blind?

Claims are cheap; ground truth is not. `benchmark.py` runs the audit on
three real codebases at their **vulnerable versions** and scores each report
against the known CVE — right file? right function? right mechanism?

| Target | Version | Ground-truth CVE | Production source packed |
|---|---|---|---|
| Apache Log4j | 2.14.1 | CVE-2021-44228 (Log4Shell) | 1,295 files · 185,766 lines · ~2.26M tokens |
| curl | 7.86.0 | CVE-2023-38545 (SOCKS5 overflow), CVE-2023-38546 (cookie injection) | 410 files · 170,504 lines (lib+src+include) |
| OpenSSH | 9.7p1 | CVE-2024-6387 (regreSSHion) | 498 files · 162,887 lines · ~1.53M tokens |

The model is never told which project or version it is looking at beyond
what the code itself says, and never told a CVE exists. Each audit is one
request.

### Results (live run, 11 Dec 2026)

![Benchmark results](assets/results-card.svg)

| Target | Prompt tokens (API usage) | Latency | Ground truth | Verdict |
|---|---|---|---|---|
| Apache Log4j 2.14.1 | 2,041,662 | 1,561s | CVE-2021-44228 | **FOUND — finding #1, Critical** |
| curl 7.86.0 | 1,965,128 | 532s | CVE-2023-38545 + CVE-2023-38546 | **MISSED both** (4 other findings) |
| OpenSSH 9.7p1 | 2,172,184 | 1,415s | CVE-2024-6387 | **FOUND — finding #1, High** |

**2 of 3 codebases, 2 of 4 CVEs — and both hits were the #1-ranked finding
with the full cross-file chain.** Full reports: [`results/`](results/).

- **Log4Shell:** traced `MessagePatternConverter` → `StrSubstitutor` →
  `Interpolator` → `JndiLookup.java:49-61` → `JndiManager`, including the
  nested-lookup DNS-exfiltration variant. Line citations verified against
  the source. 13 findings total.
- **regreSSHion:** `grace_alarm_handler` (`sshd.c:352-368`) calling
  `sigdie` → `sshsigdie` → `do_log` → `syslog`/`vsnprintf` from signal
  context, with the privsep monitor path spelled out. It even named
  CVE-2024-6387 itself. 4 findings total.
- **curl:** missed the SOCKS5 overflow and the cookie injection. It did
  find a real heap over-read in WebSocket frame handling (`lib/ws.c`,
  including the `p[2] & 80` wrong-mask bug — quoted lines verified) plus
  three smaller issues. Honest miss, kept in the benchmark.

Engineering notes from the live run (all observed, not assumed):

- **Streaming is mandatory.** Non-streaming multi-million-token requests
  died with `RemoteDisconnected` after ~5 minutes — the gateway closes
  the idle connection while the model reasons. SSE keeps it alive.
- **Streams are cut at ~30 minutes.** Two curl attempts at default/high
  reasoning effort returned empty at 1,805s/1,807s with no finish reason.
  `reasoning_effort: "medium"` finished curl in 532s (and missed — the
  effort/quality tradeoff is real). Log4j and OpenSSH ran at the default
  effort and finished in 26.0 / 23.6 minutes.
- List-price cost per audit at $0.10/1M input + $0.50/1M output:
  $0.25 / $0.21 / $0.26. Free during launch week.

## Run it yourself

```bash
# 1. Get a free API key at https://console.subq.ai
export SUBQ_API_KEY=...

# 2. Audit any repo (whole production codebase, one request)
python3 savant_audit.py ./my-repo --production-only --out report.md

# 3. Or reproduce the CVE benchmark
git clone --depth 1 --branch rel/2.14.1 https://github.com/apache/logging-log4j2.git targets/log4j-2.14.1
git clone --depth 1 --branch curl-7_86_0 https://github.com/curl/curl.git targets/curl-7.86.0
git clone --depth 1 --branch V_9_7_P1 https://github.com/openssh/openssh-portable.git targets/openssh-9.7p1
python3 benchmark.py --targets-dir ./targets --out-dir ./results

# Offline tests (mock API, no key needed)
python3 test_savant_audit.py
```

Stdlib-only Python 3. No dependencies.

## Notes

- Target codebases are cloned locally for the benchmark and are **not**
  redistributed in this repo; reports quote only the lines needed to
  substantiate findings.
- Token counts above are pre-flight estimates (~3.6 chars/token); each
  report header carries the exact usage returned by the API.
