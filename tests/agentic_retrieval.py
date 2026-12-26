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
            assert b"ng1.opaque" not in wire and b"_knowledgeRequest" not in wire and b"_knowledgeRoute" not in wire
            q = json.loads(wire)
            self.server.rounds += 1
            if self.server.scenario.startswith("mixed_"):
                scenario = self.server.scenario
                assert q["think"] is False and q["stream"] is True
                assert "_agenticAction" not in q and "actionScope" not in q
                assert len(wire) + 512 + q["options"]["num_predict"] <= 8192
                names = [tool["function"]["name"] for tool in q.get("tools", [])]
                expected_names = ["note_create_v1"] if scenario == "mixed_no_retrieval" or self.server.rounds > 1 else ["knowledge_search", "note_create_v1"]
                assert names == expected_names, (scenario, names)
                assert "Native proposal policy" in q["messages"][0]["content"]
                action = {"id":"action-1","function":{"name":"note_create_v1","arguments":{"title":"Synthetic fixture","content":"Synthetic body"}}}
                msg = {"role":"assistant","content":"","tool_calls":[action]}
                reason = "stop"
                if scenario in ("mixed_search", "mixed_duplicate_id") and self.server.rounds == 1:
                    msg["tool_calls"] = [{"id":"search-1","function":{"name":"knowledge_search","arguments":{}}}]
                elif scenario in ("mixed_search", "mixed_duplicate_id"):
                    assert provider.calls == 1
                    assert "test333" in q["messages"][-1]["content"]
                    if scenario == "mixed_duplicate_id":
                        action["id"] = "search-1"
                elif scenario == "mixed_answer":
                    msg = {"role":"assistant","content":"Ordinary answer"}
                elif scenario == "mixed_extra":
                    action["function"]["arguments"]["bucketId"] = "untrusted"
                elif scenario == "mixed_prose":
                    msg["content"] = "Unvalidated prose"
                elif scenario == "mixed_multiple":
                    msg["tool_calls"].append({"function":{"name":"knowledge_search","arguments":{}}})
                elif scenario == "mixed_text":
                    msg = {"role":"assistant","content":json.dumps(action)}
                elif scenario == "mixed_thinking":
                    msg["thinking"] = "unexpected"
                elif scenario == "mixed_unknown_field":
                    msg["approval"] = True
                elif scenario == "mixed_length":
                    reason = "length"
                return send(self, {"message":msg,"done":True,"done_reason":reason,"eval_count":8})
            assert q["think"] is (self.server.scenario == "thinking")
            assert len(wire) + 512 + q["options"]["num_predict"] <= 8192
            if self.server.rounds == 1:
                assert provider.calls == 0
                policy = q["messages"][0]["content"]
                assert "Capability selection policy" in policy
                assert "Search has not happened yet" in policy
                assert "Grounded answer policy" not in policy
                assert "If passages cannot answer" not in policy
                assert "Prefer a short paragraph" not in policy
                assert q["options"]["temperature"] == 0.1 and "repeat_penalty" not in q["options"]
                assert len(q["tools"]) == 1
                tool = q["tools"][0]["function"]
                assert "Search the authorized" in tool["description"]
                assert tool["name"] == "knowledge_search"
            if self.server.scenario in ("history", "adaptive", "history_search"):
                assert q["messages"][1]["role"] == "user"
                assert q["messages"][2] == {"role": "assistant", "content": "The example version is test333 [S1]."}
                assert len(wire) + 512 + q["options"]["num_predict"] <= 8192
            if self.server.scenario in ("direct", "history", "adaptive"):
                message = {"role": "assistant", "content": "Direct answer"}
            elif self.server.scenario == "textual_search" and self.server.rounds == 1:
                message = {"role": "assistant", "content": "Tool: " + json.dumps(q["tools"]) + " fabricated-search-sentinel"}
            elif self.server.rounds == 1 or self.server.scenario == "repeat" or (self.server.scenario in ("arguments", "repair_search", "textual_search") and self.server.rounds == 2):
                name = "ptr_tool_1" if self.server.scenario == "legacy_alias" else "knowledge_search"
                args = {"query": "widen scope"} if self.server.scenario == "arguments" or (self.server.scenario == "repair_search" and self.server.rounds == 1) else {}
                if self.server.rounds == 2 and self.server.scenario in ("arguments", "repair_search"):
                    assert provider.calls == 0
                    assert "previous proposal for knowledge_search was rejected" in q["messages"][0]["content"]
                    assert "widen scope" not in json.dumps(q)
                if self.server.scenario == "textual_search":
                    assert provider.calls == 0
                    assert "printed a function schema" in q["messages"][0]["content"]
                    assert "fabricated-search-sentinel" not in json.dumps(q)
                message = {"role": "assistant", "content": "", "tool_calls": [
                    {"id": "call_fixture", "function": {"index": 0, "name": name, "arguments": args}}]}
            else:
                assert provider.calls == 1
                result = json.loads(q["messages"][-1]["content"])
                scenario = self.server.scenario
                assert q["messages"][-1]["role"] == "user"
                assert set(result) == {"question", "evidence"}, result
                assert result["question"] == "What is the login?"
                assert not any("tool_calls" in m or m["role"] == "tool" for m in q["messages"])
                assert "Grounded answer policy" in q["messages"][0]["content"]
                assert "Execution response policy" not in q["messages"][0]["content"]
                assert "invoke knowledge search" not in q["messages"][0]["content"]
                assert "retrievalPending" not in result
                # Coverage must never affect the post-search model request.
                assert b'"retrievalComplete"' not in wire and b'"searchCoverage"' not in wire
                assert "search coverage" not in q["messages"][0]["content"].lower()
                assert bool(result["evidence"]) == (scenario not in ("empty", "partial_empty"))
                if result["evidence"]:
                    assert len(result["evidence"]) == 1
                    assert result["evidence"][0]["source"] == "S1"
                    assert result["evidence"][0]["text"] == (
                        "Unrelated cloud infrastructure." if scenario == "partial_irrelevant" else "Demo login test333.")
                assert q["options"]["temperature"] == (0.1 if scenario == "concise" else 0.2)
                assert q["options"]["repeat_penalty"] == (1.15 if scenario == "concise" else 1.1)
                if scenario in ("search", "empty"):
                    self.server.control_wires[scenario] = q
                elif scenario in ("partial", "partial_empty", "omitted"):
                    control = "empty" if scenario == "partial_empty" else "search"
                    assert q == self.server.control_wires[control], (scenario, q)
                assert "tools" not in q and "format" not in q
                # This is a wire-contract test, not model quality evaluation.
                content = {"prefix_unclosed": "<think>private-sentinel",
                           "prefix_embedded": "private-sentinel</think>Answer",
                           "prefix_repeated": "</think></think>Answer",
                           "prefix_clean": "<think>private-sentinel</think>Verified answer"}.get(scenario, "Verified answer")
                message = {"role": "assistant", "content": content}
            if self.server.scenario == "thinking":
                data = (json.dumps({"message": {"role": "assistant", "thinking": "Typed mock thinking"}, "done": False}) + "\n" +
                        json.dumps({"message": message, "done": True, "done_reason": "stop", "eval_count": 8}) + "\n").encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            else:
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
                    ("denied", False, 1), ("invalid_flag", False, 1), ("legacy_alias", False, 0), ("arguments", False, 0), ("repair_search", True, 1), ("textual_search", True, 1), ("repeat", False, 1),
                    ("history_first", True, 1), ("history", True, 0), ("adaptive", True, 0), ("history_search", True, 1),
                    ("too_large", False, 0), ("thinking", True, 1),
                    ("prefix_clean", True, 1), ("prefix_unclosed", False, 1),
                    ("prefix_embedded", False, 1), ("prefix_repeated", False, 1),
                    ("concise", True, 1), ("required_no_scope", False, 0), ("required_no_workspace", False, 0)):
                provider.scenario = model.scenario = scenario
                provider.calls = model.rounds = 0
                history_prompt = {"history_first": "1561", "history": "1561", "adaptive": "4300", "history_search": "2050",
                                  "too_large": "7000"}.get(scenario)
                run = subprocess.run([sys.argv[1]], capture_output=True, text=True, timeout=15, env={**os.environ,
                    **({"PMR_TEST_HISTORY_PROMPT": history_prompt} if history_prompt else {}),
                    **({"PMR_TEST_NO_HISTORY": "1"} if scenario == "history_first" else {}),
                    **({"PMR_TEST_THINKING": "1"} if scenario == "thinking" else {}),
                    **({"PMR_TEST_PROFILE": "concise"} if scenario == "concise" else {}),
                    **({"PMR_TEST_REQUIRED": "1"} if scenario.startswith("required_") else {}),
                    **({"PMR_TEST_DEFERRED_PTR": "1", "PMR_TEST_REQUIRED_PTR_ONLY": "1", "PMR_TEST_REQUIRED_NO_WORKSPACE": "1"} if scenario == "required_no_workspace" else {}),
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
                        assert f"retrieval_complete={int(not partial)}" in run.stdout, run.stdout
                if scenario == "legacy_alias":
                    assert model.rounds == 1 and "stage=proposal_unknown_alias" in run.stderr
                if scenario == "invalid_flag":
                    assert model.rounds == 1 and "knowledge-sources " not in run.stdout
                if scenario in ("history", "adaptive", "history_search"):
                    assert "history_pairs_received=1 history_pairs_replayed=1" in run.stdout, run.stdout
                if scenario == "adaptive":
                    assert "on-demand prompt allocation:" in run.stdout, run.stdout
                if scenario.startswith("required_"):
                    assert model.rounds == 0 and "stage=request_validation" in run.stderr
                if scenario == "too_large":
                    assert model.rounds == 0 and "stage=context_budget" in run.stderr, run.stderr
                if scenario.startswith("prefix_"):
                    assert "private-sentinel" not in run.stdout + run.stderr
                    if scenario != "prefix_clean":
                        assert "stage=model_invalid_answer_prefix" in run.stderr
                        classification = {"prefix_unclosed": "unclosed_open", "prefix_embedded": "embedded_delimiter",
                                          "prefix_repeated": "repeated_prefix"}[scenario]
                        assert "prefix_failure=" + classification in run.stderr
                if scenario == "thinking":
                    assert run.stdout.count('"thinking":"Typed mock thinking"') == 2
                    assert "Typed mock thinking" not in run.stderr
                if expected and calls:
                    assert model.rounds == (3 if scenario in ("repair_search", "textual_search") else 2) and "M3 grounded answer preparation:" in run.stdout
                if scenario in ("arguments", "repair_search"):
                    assert "category=unexpected_field" in run.stderr
                    assert run.stdout.count("M3 proposal correction scheduled:") == 1
                    assert "widen scope" not in run.stdout + run.stderr
                    assert model.rounds == (3 if expected else 2)
                if scenario == "textual_search":
                    assert "M3 textual tool output rejected" in run.stderr
                    assert "fabricated-search-sentinel" not in run.stdout + run.stderr
                print(scenario, "passed")
            # Mixed native proposal: no target is present in this fixture.
            for scenario, expected, searches, proposals in (
                ("mixed_no_retrieval",True,0,1), ("mixed_direct",True,0,1), ("mixed_answer",True,0,0),
                ("mixed_search",True,1,1), ("mixed_duplicate_id",False,1,0),
                ("mixed_extra",False,0,0), ("mixed_prose",False,0,0),
                ("mixed_multiple",False,0,0), ("mixed_text",False,0,0),
                ("mixed_thinking",False,0,0), ("mixed_unknown_field",False,0,0),
                ("mixed_length",False,0,0), ("mixed_gate_off",False,0,0)):
                provider.scenario = model.scenario = scenario
                provider.calls = model.rounds = 0
                env = {**os.environ,"PMR_TEST_DEFERRED":"1","PMR_TEST_AGENTIC_ACTION":"1",
                       "PMR_ACTION_PROPOSALS_ENABLED":"1","PMR_AGENTIC_ACTION_PROPOSALS_ENABLED":
                           "0" if scenario == "mixed_gate_off" else "1",
                       "PMR_PTR_ENABLED":"false","PMR_PROVIDER_NOTE_URL":f"https://localhost:{provider.server_port}/evidence",
                       "PMR_PROVIDER_CA_FILE":str(p / "cert.pem"),
                       "PMR_TEST_OLLAMA_URL":f"http://127.0.0.1:{model.server_port}/api/chat"}
                if scenario == "mixed_no_retrieval": env["PMR_TEST_ACTION_DIRECT"] = "1"
                run = subprocess.run([sys.argv[1]], capture_output=True, text=True, timeout=15, env=env)
                assert (run.returncode == 0) == expected, (scenario, run.stdout, run.stderr)
                assert provider.calls == searches
                if scenario == "mixed_gate_off": assert model.rounds == 0
                events = [(line.split(" ",1)[0],json.loads(line.split(" ",1)[1])) for line in run.stdout.splitlines()
                          if line.startswith(("knowledge-sources ","action-proposal ","usermessage-chk "))]
                assert sum(name=="action-proposal" for name,_ in events) == proposals, (scenario,events)
                assert sum(name=="usermessage-chk" for name,_ in events) == int(expected)
                assert "Synthetic fixture" not in run.stderr and "Synthetic body" not in run.stderr
                assert "tool-status " not in run.stdout and "execution-receipt " not in run.stdout
                if proposals:
                    assert [name for name,_ in events] == ["knowledge-sources","action-proposal","usermessage-chk"]
                    assert events[1][1] == {"actionId":"note.create.v1","arguments":{"title":"Synthetic fixture","content":"Synthetic body"}}
                    assert events[2][1]["message"] == {"role":"assistant","content":""}
                    assert events[2][1]["done_reason"] == "action_proposal" and events[2][1]["done"] is True
                print(scenario,"passed")
            # Required retrieval enters the same eager provider path used by
            # production execution_prepare, never a model-selected tool loop.
            for scenario, extra, expected, calls in (
                ("search", {}, True, 1), ("partial", {}, True, 1),
                ("empty", {}, True, 1), ("partial_empty", {}, True, 1),
                ("denied", {}, False, 1), ("invalid_flag", {}, False, 1),
                ("search", {"PMR_TEST_FRESH": "no_sources"}, False, 0),
                ("search", {"PMR_TEST_FRESH": "no_workspace"}, False, 0),
                ("search", {"PMR_TEST_HISTORY_PROMPT": "10"}, False, 0),
                ("search", {"PMR_TEST_DEFERRED_PTR": "1"}, False, 0),
                ("search", {"PMR_TEST_DEFERRED_PTR": "1", "PMR_TEST_REQUIRED": "1"}, False, 0),
                ("search", {"PMR_TEST_DEFERRED_PTR": "1", "PMR_TEST_DIRECT_HISTORY": "1"}, False, 0),
                ("search", {"PMR_TEST_THINKING": "1"}, False, 0),
                ("search", {"PMR_TEST_PROFILE": "concise"}, True, 1)):
                provider.scenario = model.scenario = scenario
                provider.calls = model.rounds = 0
                run = subprocess.run([sys.argv[1]], capture_output=True, text=True, timeout=15, env={**os.environ,
                    "PMR_TEST_DEFERRED": "1", "PMR_TEST_FRESH": "1", "PMR_PTR_ENABLED": "false",
                    "PMR_PROVIDER_NOTE_URL": f"https://localhost:{provider.server_port}/evidence",
                    "PMR_PROVIDER_CA_FILE": str(p / "cert.pem"), **extra})
                assert (run.returncode == 0) == expected, (scenario, extra, run.stdout, run.stderr)
                assert provider.calls == calls and model.rounds == 0
                assert run.stdout.count("knowledge-sources ") == int(expected)
                if expected:
                    metadata = json.loads(next(line.removeprefix("knowledge-sources ") for line in run.stdout.splitlines() if line.startswith("knowledge-sources ")))
                    prepared = json.loads(next(line.removeprefix("prepared ") for line in run.stdout.splitlines() if line.startswith("prepared ")))
                    assert metadata["retrievalAttempted"] is True
                    assert metadata["retrievalComplete"] is (not scenario.startswith("partial"))
                    assert [m["role"] for m in prepared["messages"]] == ["system", "user"]
                    assert "Grounded answer policy" in prepared["messages"][0]["content"]
                    assert not {"tools", "format", "_knowledgeRequest", "_ptrScope", "_executionMemory"} & set(prepared)
                    assert prepared["think"] is False
                    data = json.loads(prepared["messages"][1]["content"])
                    assert set(data) == {"question", "evidence"}
                    assert data["question"] == "What is the login?"
                    assert bool(data["evidence"]) == (scenario not in ("empty", "partial_empty"))
                    assert "ng1.opaque" not in json.dumps(prepared)
                print("required retrieval", scenario, extra, "passed")
        finally:
            provider.shutdown()
            model.shutdown()
            for t in threads: t.join()
