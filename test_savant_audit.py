#!/usr/bin/env python3
"""Offline tests for savant-audit (mock API server, no key needed)."""
import json
import os
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import savant_audit
import benchmark


def make_tree(root):
    os.makedirs(os.path.join(root, "src"))
    os.makedirs(os.path.join(root, "tests"))
    with open(os.path.join(root, "src", "main.py"), "w") as f:
        f.write("def login(user):\n    return check(user)\n")
    with open(os.path.join(root, "src", "auth.py"), "w") as f:
        f.write("def check(user):\n    return True  # BUG: always true\n")
    with open(os.path.join(root, "tests", "test_main.py"), "w") as f:
        f.write("def test_login():\n    assert login('x')\n")
    with open(os.path.join(root, "README.md"), "w") as f:
        f.write("# demo\n")


def test_pack():
    with tempfile.TemporaryDirectory() as root:
        make_tree(root)
        files = savant_audit.collect_files(root, production_only=True)
        rels = [r for r, _ in files]
        assert "src/main.py" in rels and "src/auth.py" in rels, rels
        assert not any("tests" in r for r in rels), rels
        packed, lines = savant_audit.pack(root, files)
        assert "===== FILE: src/auth.py" in packed
        assert "2:     return True" in packed  # line numbers present
        assert lines == 4, lines
        assert savant_audit.estimate_tokens(packed) > 0
    print("test_pack OK")


class MockHandler(BaseHTTPRequestHandler):
    last_body = None

    def do_POST(self):
        length = int(self.headers["Content-Length"])
        MockHandler.last_body = json.loads(self.rfile.read(length))
        assert self.headers["Authorization"] == "Bearer test-key"
        # SSE streaming response, same shape as the live API.
        chunks = [
            {"choices": [{"delta": {"content": "CRITICAL: auth bypass "}}]},
            {"choices": [{"delta": {"content":
                "in src/auth.py:2, check() always True."}}]},
            {"choices": [], "usage": {"prompt_tokens": 1234,
                                      "completion_tokens": 56}},
        ]
        resp = "".join(f"data: {json.dumps(c)}\n\n" for c in chunks)
        resp = (resp + "data: [DONE]\n\n").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)

    def log_message(self, *a):
        pass


def test_call():
    server = HTTPServer(("127.0.0.1", 0), MockHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    savant_audit.API_BASE = f"http://127.0.0.1:{server.server_port}/v1"
    text, usage, elapsed = savant_audit.call_savant("audit this", "test-key")
    assert "auth bypass" in text
    assert usage["prompt_tokens"] == 1234
    assert MockHandler.last_body["model"] == "subq-savant-1.4"
    assert MockHandler.last_body["messages"][0]["content"] == "audit this"
    server.shutdown()
    print("test_call OK")


def test_score():
    report = "Found in JndiLookup.java: JndiLookup does jndi lookup on input."
    s = benchmark.score_report(report, benchmark.TARGETS[0]["cves"][0])
    assert s == {"cve": "CVE-2021-44228", "file_named": True,
                 "function_named": True, "mechanism_keywords": True}, s
    s2 = benchmark.score_report("nothing here", benchmark.TARGETS[0]["cves"][0])
    assert not any([s2["file_named"], s2["function_named"]])
    print("test_score OK")


if __name__ == "__main__":
    test_pack()
    test_call()
    test_score()
    print("ALL TESTS PASS")
