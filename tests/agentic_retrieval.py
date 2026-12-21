"""One query-bound, on-demand evidence round: no PTR or credential in model input."""
import http.server
import json
import os
import pathlib
import ssl
import subprocess
import sys
import tempfile
import threading

with tempfile.TemporaryDirectory() as directory:
    p = pathlib.Path(directory)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                    "-keyout", str(p / "key.pem"), "-out", str(p / "cert.pem")],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def send(handler, obj, code=200):
        data = (json.dumps(obj) + "\n").encode()
        handler.send_response(code)
        handler.send_header("Content-Length", str(len(data)))
        handler.end_headers()
        handler.wfile.write(data)

    class Provider(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.server.calls += 1
            q = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            assert q["question"] == "What is the login?"
            assert self.headers["Authorization"] == "Bearer ng1.opaque"
            if self.server.scenario == "denied":
                return send(self, {}, 403)
            scenario = self.server.scenario
            evidence = [] if scenario in ("empty", "partial_empty") else [
                {"source": "fixture", "title": "Synthetic note",
                 "text": "Unrelated cloud infrastructure." if scenario == "partial_irrelevant" else "Demo login test333.",
                 "noteId": "00000000-0000-0000-0000-000000000002"}]
            if scenario == "omitted":
                # Provider coverage is complete, but this extra passage exceeds
                # PMR's evidence cap. The retained S1 must still reach the model.
                evidence.append({"source": "oversize", "title": "Oversize passage",
                                 "text": "x" * 4500})
            complete = scenario not in ("partial", "partial_empty", "partial_irrelevant")
            return send(self, {"evidence": evidence, "retrievalComplete": "false" if scenario == "invalid_flag" else complete})

    class Model(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            wire = self.rfile.read(int(self.headers["Content-Length"]))
            assert b"ng1.opaque" not in wire and b"_knowledgeRequest" not in wire
            q = json.loads(wire)
            self.server.rounds += 1
            assert q["think"] is False
            if self.server.rounds == 1:
                assert provider.calls == 0
                assert len(q["tools"]) == 1
                tool = q["tools"][0]["function"]
                assert "Search the authorized" in tool["description"]
            if self.server.scenario in ("history", "adaptive", "history_search"):
                assert q["messages"][1]["role"] == "user"
                assert q["messages"][2] == {"role": "assistant", "content": "The example version is test333 [S1]."}
                assert len(wire) + 512 + q["options"]["num_predict"] <= 8192
            if self.server.scenario in ("direct", "history", "adaptive"):
                message = {"role": "assistant", "content": "Direct answer"}
            elif self.server.rounds == 1 or self.server.scenario == "repeat":
                name = "ptr_tool_1"
                args = {"query": "widen scope"} if self.server.scenario == "arguments" else {}
                message = {"role": "assistant", "content": "", "tool_calls": [
                    {"function": {"name": name, "arguments": args}}]}
            else:
                assert provider.calls == 1
                result = json.loads(q["messages"][-1]["content"])
                scenario = self.server.scenario
                assert q["messages"][-1]["role"] == "tool"
                assert set(result) == {"evidence"}, result
                # Coverage must never affect the post-search model request.
                assert b'"retrievalComplete"' not in wire and b'"searchCoverage"' not in wire
                assert "search coverage" not in q["messages"][0]["content"].lower()
                assert bool(result["evidence"]) == (scenario not in ("empty", "partial_empty"))
                if result["evidence"]:
                    assert len(result["evidence"]) == 1
                    assert result["evidence"][0]["source"] == "S1"
                    assert result["evidence"][0]["text"] == (
                        "Unrelated cloud infrastructure." if scenario == "partial_irrelevant" else "Demo login test333.")
                if scenario in ("search", "empty"):
                    self.server.control_wires[scenario] = q
                elif scenario in ("partial", "partial_empty", "omitted"):
                    control = "empty" if scenario == "partial_empty" else "search"
                    assert q == self.server.control_wires[control], (scenario, q)
                assert not q["tools"]
                # This is a wire-contract test, not model quality evaluation.
                message = {"role": "assistant", "content": "Verified answer"}
            send(self, {"message": message, "done": True, "done_reason": "stop", "eval_count": 8})

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Provider) as provider, \
         http.server.ThreadingHTTPServer(("127.0.0.1", 0), Model) as model:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(p / "cert.pem", p / "key.pem")
        provider.socket = ctx.wrap_socket(provider.socket, server_side=True)
        threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in (provider, model)]
        for t in threads: t.start()
        model.control_wires = {}
        try:
            for scenario, expected, calls in (("direct", True, 0), ("search", True, 1),
                    ("empty", True, 1), ("partial", True, 1), ("partial_empty", True, 1),
                    ("partial_irrelevant", True, 1), ("omitted", True, 1),
                    ("denied", False, 1), ("invalid_flag", False, 1), ("arguments", False, 0), ("repeat", False, 1),
                    ("history_first", True, 1), ("history", True, 0), ("adaptive", True, 0), ("history_search", True, 1),
                    ("too_large", False, 0)):
                provider.scenario = model.scenario = scenario
                provider.calls = model.rounds = 0
                history_prompt = {"history_first": "1561", "history": "1561", "adaptive": "3600", "history_search": "2050",
                                  "too_large": "7000"}.get(scenario)
                run = subprocess.run([sys.argv[1]], capture_output=True, text=True, timeout=15, env={**os.environ,
                    **({"PMR_TEST_HISTORY_PROMPT": history_prompt} if history_prompt else {}),
                    **({"PMR_TEST_NO_HISTORY": "1"} if scenario == "history_first" else {}),
                    "PMR_TEST_DEFERRED": "1", "PMR_PTR_ENABLED": "false",
                    "PMR_PROVIDER_NOTE_URL": f"https://localhost:{provider.server_port}/evidence",
                    "PMR_PROVIDER_CA_FILE": str(p / "cert.pem"),
                    "PMR_TEST_OLLAMA_URL": f"http://127.0.0.1:{model.server_port}/api/chat"})
                assert (run.returncode == 0) == expected, (scenario, run.stdout, run.stderr)
                assert provider.calls == calls, (scenario, provider.calls)
                assert ('"done":true' in run.stdout) == expected, (scenario, run.stdout)
                if expected:
                    assert run.stdout.count("knowledge-sources ") == 1, run.stdout
                    metadata = json.loads(next(line.removeprefix("knowledge-sources ")
                                               for line in run.stdout.splitlines()
                                               if line.startswith("knowledge-sources ")))
                    skipped = scenario in ("direct", "history", "adaptive")
                    partial = scenario in ("partial", "partial_empty", "partial_irrelevant", "omitted")
                    assert metadata["retrievalAttempted"] is (not skipped), metadata
                    assert metadata["retrievalComplete"] is (not (skipped or partial)), metadata
                    assert "searchCoverage" not in metadata
                    assert len(metadata["sources"]) == (0 if skipped or scenario in ("empty", "partial_empty") else 1)
                    if not skipped:
                        assert f"retrieval_complete={int(not partial)}" in run.stderr, run.stderr
                if scenario == "invalid_flag":
                    assert model.rounds == 1 and "knowledge-sources " not in run.stdout
                if scenario in ("history", "adaptive", "history_search"):
                    assert "history_pairs_received=1 history_pairs_replayed=1" in run.stderr, run.stderr
                if scenario == "adaptive":
                    assert "on-demand prompt allocation:" in run.stderr, run.stderr
                if scenario == "too_large":
                    assert model.rounds == 0 and "stage=context_budget" in run.stderr, run.stderr
                print(scenario, "passed")
        finally:
            provider.shutdown()
            model.shutdown()
            for t in threads: t.join()
