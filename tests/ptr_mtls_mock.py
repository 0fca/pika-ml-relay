"""Loopback transport test. Does not demonstrate PTR worker isolation."""
import http.server
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading
import time

SMOKE = str(Path(sys.argv[1]).resolve())


def openssl(*args, cwd):
    subprocess.run(["openssl", *args], cwd=cwd, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main():
    with tempfile.TemporaryDirectory() as td:
        p = Path(td)
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", "/CN=PTR Test CA", "-keyout", "ca.key", "-out", "ca.crt", cwd=p)
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", "/CN=Unrelated Test CA", "-keyout", "other.key", "-out", "other.crt", cwd=p)
        for role, ext in (
            ("server", "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n"),
            ("client", "extendedKeyUsage=clientAuth\nsubjectAltName=URI:spiffe://pika.internal/pmr\n"),
            ("wronghost", "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:wrong.invalid\n"),
        ):
            (p / f"{role}.ext").write_text(ext)
            openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={role}",
                    "-keyout", f"{role}.key", "-out", f"{role}.csr", cwd=p)
            openssl("x509", "-req", "-days", "1", "-in", f"{role}.csr", "-CA", "ca.crt",
                    "-CAkey", "ca.key", "-CAcreateserial", "-extfile", f"{role}.ext",
                    "-out", f"{role}.crt", cwd=p)

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def respond(self, obj, raw=None):
                body = raw if raw is not None else json.dumps(obj).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if self.path == "/internal/v2/capabilities":
                    return self.respond(dict(protocolVersion=2, capabilities=[
                        dict(toolId="fixture.text_stats", toolVersion=1, digest="a"*64,
                             capabilityClass="read_only", description="Count text",
                             inputSchema={"text":"string", "needle":"string"} if getattr(self.server, "memory_case", False) else {"text":"string"},
                             resultSchema={"count":"integer"} if getattr(self.server, "memory_case", False) else {"utf8Bytes":"integer","codePoints":"integer","lineCount":"integer"}),
                        dict(toolId="fixture.text_reverse", toolVersion=1, digest=("0" if self.server.bad == "stale" else "b")*64,
                             capabilityClass="read_only", description="Reverse text", inputSchema={"text":"string"}, resultSchema={"reversed":"string"})]))
                assert self.path == "/internal/v1/capabilities"
                if self.server.bad == "duplicate":
                    return self.respond(None, b'{"protocolVersion":1,"protocolVersion":1}')
                if self.server.bad == "overflow":
                    return self.respond(None, b" " * 9000)
                self.respond(dict(protocolVersion=1, maxConcurrent=2, maxBodyBytes=16384,
                    capabilities=[dict(toolId="fixture.text_stats", toolVersion=1,
                        capabilityClass="read_only",
                        inputSchema="pika.tool.v1.fixture.text_stats.arguments",
                        resultSchema="pika.tool.v1.fixture.text_stats.result",
                        maxTextBytes=4096, maxOutputBytes=8192, maxWallTimeMs=5000)]))

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                if self.path == "/evidence":
                    self.server.evidence_calls += 1
                    assert json.loads(body)["question"] == ("Policz G we wskazanej wersji." if getattr(self.server, "history_case", False) else "What is the login?")
                    assert self.headers["Authorization"] == "Bearer ng1.opaque"
                    if getattr(self.server, "empty_search", False):
                        return self.respond({"evidence": [], "retrievalComplete": False})
                    return self.respond({"evidence":[{"source":"fixture","title":"Synthetic note","text":"Demo login","noteId":"00000000-0000-0000-0000-000000000002"}],
                                         "retrievalComplete":True})
                if self.path == "/internal/v2/publications":
                    assert self.headers["X-PTR-Publication-Secret"] == "a"*64
                    assert json.loads(body) == {"artifact": "cHJpbnQoMSk="}
                    return self.respond({"toolId": "test.publish", "toolVersion": 1, "digest": "b"*64})
                if self.path.endswith("/cancel"):
                    assert not body
                    return self.respond(dict(protocolVersion=1,
                        requestId=self.path.split("/")[-2], accepted=True))
                assert self.path in ("/internal/v1/execute", "/internal/v2/execute")
                self.server.executions += 1
                q = json.loads(body)
                expected_text = "SGF6-pl-03.04.17.17_20.04.21.1" if getattr(self.server, "memory_case", False) else "Ł😀\n"
                assert q["arguments"]["text"] == expected_text
                assert q["toolId"] in ("fixture.text_stats", "fixture.text_reverse")
                response = {k: q[k] for k in ("protocolVersion", "requestId",
                    "correlationId", "toolId", "toolVersion")}
                response.update(status="ok", errorCode=None, retryable=False,
                                result=dict(utf8Bytes=7, codePoints=3, lineCount=2))
                if getattr(self.server, "memory_case", False):
                    assert q["arguments"]["needle"] == ("G" if getattr(self.server, "history_case", False) else "p")
                    response["result"] = {"count": expected_text.count(q["arguments"]["needle"])}
                if q["protocolVersion"] == 2:
                    response["digest"] = q["digest"]
                    del response["retryable"]
                    if q["toolId"] == "fixture.text_reverse":
                        response["result"] = {"reversed": "\n😀Ł"}
                if self.server.bad == "wrong_result":
                    response["result"]["codePoints"] = "invalid" if q["protocolVersion"] == 2 else 4
                if self.server.bad == "wrong_id":
                    response["requestId"] = "11111111-1111-1111-1111-111111111111"
                self.respond(response)

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.bad = None
        server.executions = 0
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_cert_chain(p / "server.crt", p / "server.key")
        context.load_verify_locations(p / "ca.crt")
        server.socket = context.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        env = dict(os.environ, PMR_PTR_ENABLED="true",
                   PMR_PTR_URL=f"https://localhost:{server.server_port}",
                   PMR_PTR_CA_FILE=str(p / "ca.crt"), PMR_PTR_CLIENT_CERT=str(p / "client.crt"),
                   PMR_PTR_CLIENT_KEY=str(p / "client.key"),
                   PMR_PTR_CONNECT_TIMEOUT_MS="1000", PMR_PTR_REQUEST_TIMEOUT_MS="3000",
                   HTTPS_PROXY="http://127.0.0.1:1", NO_PROXY="")
        try:
            def invoke(expected, **changes):
                proc = subprocess.run([SMOKE], env=env | changes, capture_output=True,
                                      text=True, timeout=10)
                assert (proc.returncode == 0) == expected, (proc.stdout, proc.stderr)
                return proc.stderr

            invoke(True)
            assert 'publication: ok' in invoke(True, PMR_TEST_PUBLICATION='true')
            for bad in ("duplicate", "overflow", "wrong_result", "wrong_id"):
                server.bad = bad
                assert "protocol_error" in invoke(False)
            server.bad = None
            # Same CA and reachable DNS name, but a different server SAN.
            wrong = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            wrong.bad = None
            wrong_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            wrong_context.minimum_version = ssl.TLSVersion.TLSv1_3
            wrong_context.verify_mode = ssl.CERT_REQUIRED
            wrong_context.load_cert_chain(p / "wronghost.crt", p / "wronghost.key")
            wrong_context.load_verify_locations(p / "ca.crt")
            wrong.socket = wrong_context.wrap_socket(wrong.socket, server_side=True)
            wrong_thread = threading.Thread(target=wrong.serve_forever, daemon=True)
            wrong_thread.start()
            try:
                assert "transport" in invoke(False,
                    PMR_PTR_URL=f"https://localhost:{wrong.server_port}")
            finally:
                wrong.shutdown()
                wrong.server_close()
                wrong_thread.join()
            assert "transport" in invoke(False, PMR_PTR_CA_FILE=str(p / "other.crt"))
            assert "transport" in invoke(False, PMR_PTR_CLIENT_KEY=str(p / "server.key"))
            assert "disabled" in invoke(False, PMR_PTR_ENABLED="false")
            print("Mock mTLS: success + malformed/oversize/mismatch/credential/disabled negatives passed")

            if len(sys.argv) > 2:
                class Ollama(http.server.BaseHTTPRequestHandler):
                    def log_message(self, *_):
                        pass

                    def do_POST(self):
                        assert self.path == "/api/chat"
                        q = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                        assert q["stream"] is True
                        assert q["think"] == (self.server.scenario in ("thinking", "thinking_truncated") or
                            (self.server.scenario == "required_thinking" and server.executions > 0))
                        self.server.rounds += 1
                        if self.server.scenario == "timeout":
                            time.sleep(1.5)
                            return
                        if self.server.scenario == "unsupported":
                            result = json.dumps({"error": "private-model-error-sentinel"}).encode()
                            self.send_response(400)
                            self.send_header("Content-Length", str(len(result)))
                            self.end_headers()
                            self.wfile.write(result)
                            return
                        tool = {"name": "ptr_tool_1",
                                "arguments": {"text": "Ł😀\n"}}
                        if self.server.scenario == "unknown":
                            tool["name"] = "unapproved"
                        if self.server.scenario == "extra":
                            tool["arguments"]["url"] = "private-argument-sentinel"
                        repair_cases = ("extra", "repair_success", "repair_missing", "repair_switch", "repair_answer", "repair_no_budget")
                        if self.server.scenario in repair_cases and self.server.rounds == 1:
                            if self.server.scenario == "repair_missing":
                                tool["arguments"] = {}
                            elif self.server.scenario != "extra":
                                tool["arguments"] = {"text": 42}
                        if self.server.scenario in repair_cases and self.server.rounds == 2:
                            assert server.executions == 0
                            assert "previous proposal for ptr_tool_1 was rejected" in q["messages"][0]["content"]
                            assert len(q["messages"]) == 2
                            assert "private-argument-sentinel" not in json.dumps(q)
                            assert q["options"]["num_predict"] <= 1024 - 10 - 128
                            if self.server.scenario == "repair_switch":
                                tool["name"] = "ptr_tool_2"
                        textual_cases = ("text_leak_repair", "text_leak_repeat", "text_leak_answer", "text_leak_ambiguous", "text_leak_after_dispatch")
                        if self.server.scenario in ("text_leak_repair", "text_leak_repeat", "text_leak_answer") and self.server.rounds == 2:
                            assert server.executions == 0
                            assert "printed a function schema or simulated a tool call" in q["messages"][0]["content"]
                            assert len(q["messages"]) == 2
                            assert "fabricated-result-sentinel" not in json.dumps(q)
                            assert q["options"]["num_predict"] <= 1024 - 10 - 128
                        if self.server.scenario == "small_context":
                            tool["name"] = "ptr_tool_2"
                        if self.server.scenario == "multi" and self.server.rounds == 2:
                            tool["name"] = "ptr_tool_2"
                        if self.server.scenario.startswith("required_"):
                            scenario = self.server.scenario
                            n = self.server.rounds
                            assert "_requireToolExecution" not in q and "requireToolExecution" not in q
                            assert "ng1.opaque" not in json.dumps(q)
                            assert "manual-answer-sentinel" not in json.dumps(q)
                            assert "tools" not in q
                            assert "executionMemory" not in q and "_executionMemory" not in q
                            if scenario in ("required_memory", "required_memory_search", "required_memory_schema"):
                                assert len(q["messages"]) == 16
                                data = json.loads(q["messages"][-1]["content"])
                                assert "fixture.text_stats" not in json.dumps(q) and "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" not in json.dumps(q)
                                if server.executions == 0 and scenario != "required_memory_schema":
                                    past = data["previousExecutions"]
                                    assert [r["turn"] for r in past] == list(range(1,8))
                                    assert past[-1]["arguments"] == {"text": "SGF6-pl-03.04.17.17_20.04.21.1", "needle": "G"}
                                    assert all(r["capability"] == "ptr_tool_1" for r in past)
                                    assert "keep its exact unchanged arguments" in q["messages"][0]["content"]
                                    tool["arguments"] = past[-1]["arguments"] | {"needle": "p"}
                                else:
                                    assert "previousExecutions" not in data and "prior-operand-sentinel" not in json.dumps(q)
                            if scenario in ("required_first_history", "required_empty_history"):
                                assert len(q["messages"]) == 4 and q["messages"][2]["content"] == "SGF6-pl-03.04.17.17_20.04.21.1 [S1]"
                                data = json.loads(q["messages"][-1]["content"])
                                assert data["question"] == "Policz G we wskazanej wersji."
                                assert "previousExecutions" not in data
                                tool["arguments"] = {"text": q["messages"][2]["content"].split(" ")[0], "needle":"G"}
                            if server.executions == 0:
                                branches = q["format"]["anyOf"]
                                names = [b["properties"]["capability"]["enum"][0] for b in branches]
                                assert q["format"]["type"] == "object" and q["think"] is False
                                assert all(b["additionalProperties"] is False and
                                    set(b["required"]) == {"capability", "arguments"} and
                                    b["properties"]["arguments"]["additionalProperties"] is False for b in branches)
                                assert "knowledge_search" not in names and "none" in names
                                assert "Required execution planning policy" in q["messages"][0]["content"]
                                retrieval_cases = ("required_combined", "required_after_search", "required_memory_search", "required_empty_history", "required_empty_decline")
                                if n == 1:
                                    assert "knowledge_search_then_compute" not in names
                                    assert "Direct computation stage" in q["messages"][0]["content"]
                                if scenario != "required_ptr_only":
                                    data = json.loads(q["messages"][-1]["content"])
                                    assert "retrievalPending" not in data
                                    assert "evidence" not in data or data["evidence"]
                                if n == 2 and scenario in retrieval_cases + ("required_decline",):
                                    assert "knowledge_search_then_compute" in names and server.evidence_calls == 0
                                if n > 2 and scenario in retrieval_cases:
                                    assert "knowledge_search_then_compute" not in names and server.evidence_calls == 1
                                plan = {"capability": tool["name"], "arguments": tool["arguments"]}
                                if (scenario in ("required_recover", "required_ptr_only") and n == 1) or scenario == "required_refuse":
                                    message = {"role": "assistant", "content": "manual-answer-sentinel"}
                                elif scenario in retrieval_cases and n == 1:
                                    message = {"role":"assistant", "content":'{"capability":"none","arguments":{}}'}
                                elif scenario == "required_search_only" and n == 1:
                                    message = {"role":"assistant", "content":'{"capability":"knowledge_search","arguments":{}}'}
                                elif scenario in retrieval_cases and n == 2:
                                    message = {"role":"assistant", "content":'{"capability":"knowledge_search_then_compute","arguments":{}}'}
                                elif scenario == "required_after_search" and n in (3, 4):
                                    message = {"role":"assistant", "content":"manual-answer-sentinel"}
                                elif scenario in ("required_decline", "required_empty_decline"):
                                    message = {"role":"assistant", "content":'{"capability":"none","arguments":{}}'}
                                elif scenario == "required_native":
                                    message = {"role": "assistant", "content": "", "tool_calls": [{"function": tool}]}
                                elif scenario == "required_duplicate":
                                    message = {"role": "assistant", "content": '{"capability":"ptr_tool_1","capability":"ptr_tool_1","arguments":{"text":"x"}}'}
                                elif scenario == "required_badargs" and n == 1:
                                    message = {"role": "assistant", "content": json.dumps({"capability":tool["name"],"arguments":{"text":"x","extra":"private-argument-sentinel"}})}
                                else:
                                    if scenario in ("required_recover", "required_ptr_only", "required_badargs"):
                                        assert "Previous plan was rejected" in q["messages"][0]["content"]
                                        assert "private-argument-sentinel" not in json.dumps(q)
                                    message = {"role": "assistant", "content": json.dumps(plan)}
                            else:
                                assert "format" not in q and "Required execution planning policy" not in q["messages"][0]["content"]
                                assert q["messages"][-1]["role"] == "user"
                                data = json.loads(q["messages"][-1]["content"])
                                expected_result = {"count":1} if scenario in ("required_memory","required_memory_search","required_first_history","required_empty_history") else {"utf8Bytes":7,"codePoints":3,"lineCount":2}
                                assert data["toolResult"] == {"capability":"ptr_tool_1","result":expected_result}
                                assert "retrievalPending" not in data and ("evidence" not in data or data["evidence"])
                                assert all("tool_calls" not in m for m in q["messages"])
                                if scenario == "required_combined":
                                    assert data["evidence"][0]["source"] == "S1"
                                assert q["options"]["temperature"] == 0.2 and q["options"]["repeat_penalty"] == 1.1
                                if scenario == "required_final_native":
                                    message = {"role":"assistant","content":"","tool_calls":[{"function":tool}]}
                                elif scenario == "required_final_echo":
                                    message = {"role":"assistant","content":json.dumps({"capability":tool["name"],"arguments":tool["arguments"]})}
                                else:
                                    message = {"role": "assistant", "content": "Verified answer"}
                        elif self.server.scenario.startswith("agentic_"):
                            assert "_knowledgeRequest" not in q and "ng1.opaque" not in json.dumps(q) and "_knowledgeRoute" not in json.dumps(q)
                            sequence = {"agentic_tool_only": [1], "agentic_search_tool": [4, 1],
                                        "agentic_tool_search": [1, 3], "agentic_duplicate_search_id": [4, 1],
                                        "agentic_search_only": [3], "agentic_search_only_reject_ptr": [3, 1], "agentic_legacy_alias": [3], "agentic_single_ptr_search": [3],
                                        "agentic_repair_after_search": [4, 1, 1]}[self.server.scenario]
                            if self.server.rounds == 1:
                                assert server.evidence_calls == 0
                                assert "Capability selection policy" in q["messages"][0]["content"]
                                assert "Grounded answer policy" not in q["messages"][0]["content"]
                                ptr_names = ["ptr_tool_1"] if self.server.scenario == "agentic_single_ptr_search" else ["ptr_tool_1", "ptr_tool_2"]
                                assert [t["function"]["name"] for t in q["tools"]] == ptr_names + ["knowledge_search", "knowledge_search_then_compute"]
                                assert all(t["function"]["parameters"]["properties"] == {} for t in q["tools"][-2:])
                            prior = sequence[:self.server.rounds - 1]
                            search_done = 3 in prior or 4 in prior
                            if "tools" in q:
                                assert q["options"]["temperature"] == 0.1 and "repeat_penalty" not in q["options"]
                            else:
                                assert q["options"]["temperature"] == 0.2 and q["options"]["repeat_penalty"] == 1.1
                            if server.executions > 0 and not (search_done and prior[-1] in (3, 4)):
                                assert "Tool result answer policy" in q["messages"][0]["content"]
                            if search_done:
                                if prior[-1] in (3, 4):
                                    assert ("Computation selection policy" if 4 in prior else "Grounded answer policy") in q["messages"][0]["content"]
                                elif server.executions > 0:
                                    assert "Tool result answer policy" in q["messages"][0]["content"]
                                data = json.loads(q["messages"][1]["content"])
                                assert set(data) == {"question", "evidence"} and data["question"] == "What is the login?"
                                assert data["evidence"] and data["evidence"][0]["source"] == "S1"
                                assert all(m.get("tool_name") not in ("knowledge_search", "knowledge_search_then_compute") for m in q["messages"])
                                if 4 in prior:
                                    assert [t["function"]["name"] for t in q["tools"]] == ["ptr_tool_1", "ptr_tool_2"]
                                else:
                                    assert "tools" not in q
                                    assert "No further tools are available" in q["messages"][0]["content"]
                                if server.executions > 0:
                                    assert q["messages"][-1]["role"] == "tool"
                                    assert json.loads(q["messages"][-1]["content"])["codePoints"] == 3
                            if self.server.rounds <= len(sequence):
                                choice = sequence[self.server.rounds - 1]
                                tool = {"name": {3: "knowledge_search", 4: "knowledge_search_then_compute"}.get(choice, f"ptr_tool_{choice}"), "arguments": {} if choice in (3, 4) else {"text": "Ł😀\n"}}
                                if self.server.scenario == "agentic_repair_after_search":
                                    if self.server.rounds == 2:
                                        tool["arguments"] = {"text": False}
                                    if self.server.rounds == 3:
                                        assert "previous proposal for ptr_tool_1 was rejected" in q["messages"][0]["content"]
                                        assert server.executions == 0
                                        assert len(q["messages"]) == 2
                                if self.server.scenario == "agentic_legacy_alias":
                                    tool["name"] = "ptr_tool_3"
                                proposal = {"function": tool}
                                if self.server.scenario == "agentic_duplicate_search_id":
                                    proposal["id"] = "same_call"
                                message = {"role": "assistant", "content": "", "tool_calls":[proposal]}
                            else:
                                message = {"role": "assistant", "content": "Verified answer"}
                        elif (self.server.scenario in textual_cases and
                              ((self.server.rounds == 1 and self.server.scenario != "text_leak_after_dispatch") or
                               (self.server.rounds == 2 and self.server.scenario in ("text_leak_repeat", "text_leak_after_dispatch")))):
                            schemas = q["tools"][:2] if self.server.scenario == "text_leak_ambiguous" else [q["tools"][0]]
                            message = {"role": "assistant", "content": "Use the tool: **" + json.dumps(schemas) +
                                       "**\nOutput from the tool: fabricated-result-sentinel"}
                        elif self.server.scenario == "text_leak_answer" and self.server.rounds == 2:
                            message = {"role": "assistant", "content": "Unverified answer"}
                        elif self.server.scenario == "text_mention":
                            message = {"role": "assistant", "content": 'Verified answer referring to "ptr_tool_1" in prose.'}
                        elif self.server.scenario == "repair_answer" and self.server.rounds == 2:
                            message = {"role": "assistant", "content": "Unverified answer"}
                        elif self.server.scenario == "mixed_ptr_action":
                            names = [item["function"]["name"] for item in q["tools"]]
                            assert names == ["ptr_tool_1","ptr_tool_2","note_create_v1"]
                            assert "_agenticAction" not in q and "_ptrScope" not in q
                            if self.server.rounds == 1:
                                message = {"role":"assistant","content":"","tool_calls":[{"id":"read-1","function":tool}]}
                            else:
                                assert server.executions == 1
                                assert q["messages"][-1]["role"] == "tool"
                                assert json.loads(q["messages"][-1]["content"])["codePoints"] == 3
                                message = {"role":"assistant","content":"","tool_calls":[{"id":"action-1","function":{
                                    "name":"note_create_v1","arguments":{"title":"Count","content":"3 code points"}}}]}
                        elif self.server.scenario == "direct":
                            message = {"role": "assistant", "content": "Verified answer"}
                        elif self.server.rounds == 1 or (self.server.scenario in repair_cases + ("text_leak_repair",) and self.server.rounds == 2) or self.server.scenario in ("limit", "duplicate_id") or (self.server.scenario == "multi" and self.server.rounds == 2):
                            call = {"function": tool}
                            if self.server.scenario in ("id", "invalid_id", "duplicate_id", "thinking"):
                                call["id"] = "bad/id" if self.server.scenario == "invalid_id" else "call_6mclrwsu"
                                tool["index"] = 0
                            message = {"role": "assistant", "content": "",
                                       "tool_calls": [call]}
                            if self.server.scenario == "id":
                                message["content"] = "private-reasoning-sentinel</think>\n"

                        else:
                            if self.server.scenario in repair_cases + ("text_leak_repair",):
                                assert "previous proposal" not in q["messages"][0]["content"]
                                assert "printed a function schema" not in q["messages"][0]["content"]
                            reply = q["messages"][-1]
                            assert reply["role"] == "tool"
                            assert q["messages"][0]["role"] == "system"
                            assert "answer directly when sufficient" in q["messages"][0]["content"]
                            if self.server.scenario == "multi":
                                assert reply["tool_name"] == "ptr_tool_2"
                                assert json.loads(reply["content"]) == {"reversed": "\n😀Ł"}
                                assert q["options"]["num_predict"] == 1004
                            else:
                                assert reply["tool_name"] == "ptr_tool_1"
                                assert json.loads(reply["content"]) == dict(utf8Bytes=7, codePoints=3, lineCount=2)
                                if self.server.scenario == "budget_2048":
                                    assert q["options"]["num_predict"] == 1152
                                elif self.server.scenario == "budget_4096":
                                    assert q["options"]["num_predict"] == 3200
                                else:
                                    assert q["options"]["num_predict"] == (1004 if self.server.scenario in ("repair_success", "repair_missing", "text_leak_repair") else 1014)
                            if self.server.scenario in ("id", "thinking"):
                                assert reply["tool_call_id"] == "call_6mclrwsu"
                                assert q["messages"][-2]["tool_calls"][0]["id"] == reply["tool_call_id"]
                            else:
                                assert "tool_call_id" not in reply
                            content = "Verified answer"
                            if self.server.scenario in ("number_only", "number_with_evidence"):
                                content = str(json.loads(reply["content"])["codePoints"])
                            elif self.server.scenario == "sentence":
                                content = "The text contains 3 code points."
                            if self.server.scenario == "think_prefix":
                                content = "<think>private-reasoning-sentinel</think>\n\n" + content
                            elif self.server.scenario == "think_close":
                                content = "</think>\n\n" + content
                            elif self.server.scenario == "think_unclosed":
                                content = "<think>private-reasoning-sentinel"
                            message = {"role": "assistant", "content": content}
                        records = []
                        if self.server.scenario in ("thinking", "thinking_truncated", "unexpected_thinking"):
                            records.append(dict(message={"role": "assistant", "thinking": "Typed thinking "}, done=False))
                            records.append(dict(message={"role": "assistant", "thinking": "chunk"}, done=False))
                        records.append(dict(message=message, done=False))
                        if self.server.scenario not in ("truncated", "thinking_truncated"):
                            budget_case = self.server.scenario in ("budget_2048", "budget_4096")
                            length = self.server.scenario in ("length", "initial_limit_3072") or (
                                self.server.scenario == "budget_2048" and self.server.rounds == 2)
                            eval_count = 896 if budget_case and self.server.rounds == 1 else (
                                q["options"]["num_predict"] if length and (budget_case or self.server.scenario == "initial_limit_3072") else 1300 if budget_case else 10)
                            if self.server.scenario == "repair_no_budget":
                                eval_count = 128
                            terminal = dict(message={"role": "assistant", "content": ""}, done=True,
                                done_reason="length" if length else "stop", eval_count=eval_count,
                                eval_duration=1000000)
                            if self.server.scenario == "missing_count":
                                del terminal["eval_count"]
                            if self.server.scenario == "invalid_count":
                                terminal["eval_count"] = q["options"]["num_predict"] + 1
                            records.append(terminal)
                        result = "".join(json.dumps(record) + "\n" for record in records).encode()
                        self.send_response(200)
                        self.send_header("Content-Type", "application/x-ndjson")
                        self.send_header("Content-Length", str(len(result)))
                        self.end_headers()
                        self.wfile.write(result[:17])
                        self.wfile.flush()
                        self.wfile.write(result[17:])

                ollama = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Ollama)
                thread = threading.Thread(target=ollama.serve_forever, daemon=True)
                thread.start()
                try:
                    for scenario, expected, calls in (("normal", True, 1), ("multi", True, 2), ("stale", False, 0),
                        ("unknown", False, 0), ("extra", False, 0), ("repair_success", True, 1),
                        ("repair_missing", True, 1), ("repair_switch", False, 0), ("repair_answer", False, 0),
                        ("repair_no_budget", False, 0), ("limit", False, 3),
                        ("text_leak_repair", True, 1), ("text_leak_repeat", False, 0), ("text_leak_answer", False, 0),
                        ("text_leak_ambiguous", False, 0), ("text_leak_after_dispatch", False, 1), ("text_mention", True, 0),
                        ("wrong_result", False, 1), ("unsupported", False, 0), ("length", False, 0), ("initial_limit_3072", False, 0), ("small_context", False, 0),
                        ("think_prefix", True, 1), ("think_close", True, 1), ("think_unclosed", False, 1),
                        ("id", True, 1), ("invalid_id", False, 0), ("duplicate_id", False, 1),
                        ("thinking", True, 1), ("thinking_truncated", False, 0), ("unexpected_thinking", False, 0),
                        ("truncated", False, 0), ("direct", True, 0), ("mixed_ptr_action", True, 1), ("budget_2048", False, 1),
                        ("budget_4096", True, 1), ("missing_count", False, 0), ("invalid_count", False, 0),
                        ("number_only", True, 1), ("number_with_evidence", True, 1), ("sentence", True, 1),
                        ("cancel_after_tool", False, 1), ("timeout", False, 0),
                        ("agentic_tool_only", True, 1), ("agentic_search_tool", True, 1), ("agentic_tool_search", True, 1), ("agentic_duplicate_search_id", False, 0),
                        ("agentic_search_only", True, 0), ("agentic_search_only_reject_ptr", False, 0), ("agentic_legacy_alias", False, 0), ("agentic_single_ptr_search", True, 0),
                        ("agentic_repair_after_search", True, 1),
                        ("required_recover", True, 1), ("required_refuse", False, 0),
                        ("required_combined", True, 1), ("required_after_search", False, 0),
                        ("required_search_only", False, 0), ("required_ptr_only", True, 1),
                        ("required_failed_result", False, 1), ("required_decline", False, 0),
                        ("required_native", False, 0), ("required_duplicate", False, 0), ("required_badargs", True, 1),
                        ("required_thinking", True, 1), ("required_final_native", False, 1), ("required_final_echo", False, 1),
                        ("required_memory", True, 1), ("required_memory_search", True, 1),
                        ("required_memory_schema", True, 1), ("required_memory_stale", False, 0),
                        ("required_first_history", True, 1), ("required_empty_history", True, 1),
                        ("required_empty_decline", False, 0)):
                        ollama.scenario = scenario
                        ollama.rounds = 0
                        server.executions = 0
                        server.history_case = scenario in ("required_first_history", "required_empty_history")
                        server.memory_case = scenario in ("required_memory", "required_memory_search") or server.history_case
                        server.empty_search = scenario in ("required_empty_history", "required_empty_decline")
                        server.evidence_calls = 0
                        server.bad = "wrong_result" if scenario == "required_failed_result" else scenario if scenario in ("wrong_result", "stale") else None
                        proc = subprocess.run([str(Path(sys.argv[2]).resolve())],
                            env=env | {"PMR_TEST_OLLAMA_URL": f"http://127.0.0.1:{ollama.server_port}/api/chat"} |
                                ({"PMR_TEST_DEFERRED":"1", "PMR_TEST_DEFERRED_PTR":"1",
                                  "PMR_PROVIDER_NOTE_URL":f"https://localhost:{server.server_port}/evidence",
                                  "PMR_PROVIDER_CA_FILE":str(p / "ca.crt"),
                                  "PMR_PROVIDER_CLIENT_CERT":str(p / "client.crt"),
                                  "PMR_PROVIDER_CLIENT_KEY":str(p / "client.key")} if scenario.startswith(("agentic_", "required_")) else {}) |
                                ({"PMR_TEST_REQUIRED":"1"} if scenario.startswith("required_") else {}) |
                                ({"PMR_TEST_AGENTIC_ACTION":"1","PMR_TEST_ACTION_DIRECT":"1","PMR_TEST_DEFERRED_PTR":"1",
                                  "PMR_ACTION_PROPOSALS_ENABLED":"1","PMR_AGENTIC_ACTION_PROPOSALS_ENABLED":"1"}
                                 if scenario == "mixed_ptr_action" else {}) |
                                ({"PMR_TEST_DIRECT_HISTORY":"1"} if server.history_case else {}) |
                                ({"PMR_TEST_MEMORY":"1"} if scenario.startswith("required_memory") else {}) |
                                ({"PMR_TEST_MEMORY_SCHEMA":"1"} if scenario == "required_memory_schema" else {}) |
                                ({"PMR_TEST_MEMORY_STALE":"1"} if scenario == "required_memory_stale" else {}) |
                                ({"PMR_TEST_REQUIRED_PTR_ONLY":"1"} if scenario == "required_ptr_only" else {}) |
                                ({"PMR_TEST_SMALL_CONTEXT": "1"} if scenario == "small_context" else {}) |
                                ({"PMR_TEST_SINGLE_PTR":"1"} if scenario == "agentic_single_ptr_search" else {}) |
                                ({"PMR_TEST_BUDGET":"256"} if scenario == "repair_no_budget" else {}) |
                                ({"PMR_TEST_THINKING": "1"} if scenario in ("thinking", "thinking_truncated", "required_thinking") else {}) |
                                ({"PMR_TEST_BUDGET": scenario.split("_")[1],
                                  "PMR_EXECUTION_METRICS_LOG_ENABLED": "true", "PMR_PROMETHEUS_METRICS_ENABLED": "true"}
                                 if scenario.startswith("budget_") else {}) |
                                ({"PMR_TEST_BUDGET":"3072", "PMR_EXECUTION_METRICS_LOG_ENABLED":"true",
                                  "PMR_PROMETHEUS_METRICS_ENABLED":"true"} if scenario == "initial_limit_3072" else {}) |
                                ({"PMR_TEST_QUESTION": "Count code points; return only the number."}
                                 if scenario == "number_only" else
                                 {"PMR_TEST_QUESTION": json.dumps({"question":"Count code points; return only the number.",
                                    "evidence":[{"source":"S1","text":"Unrelated document"}]})}
                                 if scenario == "number_with_evidence" else
                                 {"PMR_TEST_QUESTION":"Count code points in a full sentence."} if scenario == "sentence" else {}) |
                                ({"PMR_TEST_CANCEL":"1", "PMR_PROMETHEUS_METRICS_ENABLED":"true"} if scenario == "cancel_after_tool" else
                                 {"PMR_TEST_TIMEOUT":"1", "PMR_PROMETHEUS_METRICS_ENABLED":"true"} if scenario == "timeout" else {}),
                            capture_output=True, text=True, timeout=15)
                        assert (proc.returncode == 0) == expected, (scenario, proc.stdout, proc.stderr)
                        assert server.executions == calls, (scenario, server.executions)
                        assert ('"done":true' in proc.stdout) == expected, (scenario, proc.stdout)
                        if scenario == "mixed_ptr_action":
                            assert ollama.rounds == 2 and server.evidence_calls == 0
                            assert proc.stdout.count("action-proposal ") == 1
                            assert proc.stdout.count('"done_reason":"action_proposal"') == 1
                            assert proc.stdout.count('"status":"completed"') == 1
                            assert "3 code points" not in proc.stderr
                            print(scenario,"passed")
                            continue
                        if scenario.startswith("required_"):
                            assert "manual-answer-sentinel" not in proc.stdout + proc.stderr
                            if scenario == "required_memory_stale":
                                assert ollama.rounds == 0 and "stage=request_validation" in proc.stderr
                                print(scenario, "passed")
                                continue
                            assert server.evidence_calls == int(scenario in ("required_combined", "required_after_search", "required_memory_search", "required_empty_history", "required_empty_decline"))
                            if scenario.startswith("required_memory") or server.history_case:
                                events = [json.loads(line.split(" ", 1)[1]) for line in proc.stdout.splitlines()
                                          if line.startswith("execution-receipt ")]
                                expected_args = {"text":"SGF6-pl-03.04.17.17_20.04.21.1","needle":"G" if server.history_case else "p"} if server.memory_case else {"text":"Ł😀\n"}
                                assert len(events) == 1 and events[0]["arguments"] == expected_args
                                assert "prior-operand-sentinel" not in proc.stdout + proc.stderr
                            assert ollama.rounds == {"required_recover": 3, "required_refuse": 2, "required_combined": 4,
                                "required_after_search": 4, "required_search_only": 1, "required_ptr_only": 3,
                                "required_failed_result": 1, "required_decline": 2, "required_native": 1,
                                "required_duplicate": 2, "required_badargs": 3, "required_thinking": 2,
                                "required_final_native": 2, "required_final_echo": 2, "required_memory": 2,
                                "required_memory_search": 4, "required_memory_schema": 2,
                                "required_first_history": 2, "required_empty_history": 4, "required_empty_decline": 3}[scenario]
                            if expected:
                                assert '"status":"completed"' in proc.stdout and "Verified answer" in proc.stdout
                            elif scenario in ("required_final_native", "required_final_echo"):
                                assert "stage=plan_final_" in proc.stderr
                                assert '"status":"completed"' in proc.stdout
                            else:
                                assert "failure_code=PMR_REQUIRED_TOOL_NOT_EXECUTED" in proc.stderr
                                assert '"status":"completed"' not in proc.stdout
                            print(scenario, "passed")
                            continue
                        if scenario == "cancel_after_tool":
                            assert ollama.rounds == 1
                            assert 'pmr_execution_duration_seconds_count{phase="turn",outcome="cancelled"} 1' in proc.stdout
                        if scenario == "timeout":
                            assert 'pmr_execution_duration_seconds_count{phase="turn",outcome="timeout"} 1' in proc.stdout
                        if scenario.startswith("budget_"):
                            assert 'pmr_execution_model_generated_tokens_total{phase="initial",outcome="ok"} 896' in proc.stdout
                            assert "remaining_before=" in proc.stdout
                            if scenario == "budget_2048":
                                assert 'pmr_execution_model_output_limit_total{phase="post_tool",outcome="failed"} 1' in proc.stdout
                        if scenario in ("length", "initial_limit_3072"):
                            assert "failure_code=PMR_TOOL_INITIAL_OUTPUT_LIMIT" in proc.stderr
                            assert ollama.rounds == 1
                        if scenario == "initial_limit_3072":
                            assert 'pmr_execution_model_generated_tokens_total{phase="initial",outcome="failed"} 2304' in proc.stdout
                            assert "remaining_after=768" in proc.stdout
                        if scenario == "budget_2048":
                            assert "failure_code=PMR_TOOL_FOLLOWUP_OUTPUT_LIMIT" in proc.stderr
                        if scenario in ("thinking", "thinking_truncated"):
                            assert '"thinking":"Typed thinking "' in proc.stdout
                            assert '"thinking":"chunk"' in proc.stdout
                            assert "Typed thinking" not in proc.stderr
                            if expected:
                                assert proc.stdout.index('"thinking"') < proc.stdout.index('"status":"running"')
                        else:
                            assert '"thinking"' not in proc.stdout
                        assert "private-reasoning-sentinel" not in proc.stdout + proc.stderr
                        assert "private-argument-sentinel" not in proc.stdout + proc.stderr
                        assert "fabricated-result-sentinel" not in proc.stdout + proc.stderr
                        if scenario.startswith("text_leak_"):
                            assert "M3 textual tool output rejected:" in proc.stderr
                            assert proc.stdout.count("M3 proposal correction scheduled:") == int(scenario in ("text_leak_repair", "text_leak_repeat", "text_leak_answer"))
                            assert ollama.rounds == (3 if expected else 1 if scenario == "text_leak_ambiguous" else 2)
                        if scenario in ("extra", "repair_success", "repair_missing", "repair_switch", "repair_answer", "repair_no_budget"):
                            category = "unexpected_field" if scenario == "extra" else "missing_field" if scenario == "repair_missing" else "wrong_type"
                            assert "category=" + category in proc.stderr
                            assert proc.stdout.count("M3 proposal correction scheduled:") == (0 if scenario == "repair_no_budget" else 1)
                            assert ollama.rounds == (3 if expected else 1 if scenario == "repair_no_budget" else 2)
                        if expected:
                            if calls:
                                assert '"status":"completed"' in proc.stdout
                            extra = int(scenario in ("agentic_search_tool", "agentic_tool_search", "agentic_search_only", "agentic_repair_after_search", "agentic_single_ptr_search"))
                            assert ollama.rounds == calls + 1 + extra + int(scenario in ("repair_success", "repair_missing", "agentic_repair_after_search", "text_leak_repair"))
                            if scenario.startswith("agentic_"):
                                assert server.evidence_calls == extra
                                assert proc.stdout.count("knowledge-sources ") == 1
                                assert ('"call":1' in proc.stdout) == bool(calls)
                                assert ('"retrievalAttempted":false' in proc.stdout) == (extra == 0)
                            if scenario in ("number_only", "number_with_evidence"):
                                assert '"content":"3"' in proc.stdout
                            elif scenario == "sentence":
                                assert '"content":"The text contains 3 code points."' in proc.stdout
                            else:
                                assert "Verified answer" in proc.stdout
                            assert "</think>" not in proc.stdout
                        else:
                            stages = {
                                "stale": "capability_pin_mismatch",
                                "unknown": "proposal_unknown_alias",
                                "extra": "proposal_arguments",
                                "repair_switch": "proposal_correction_expected",
                                "repair_answer": "proposal_correction_expected",
                                "repair_no_budget": "proposal_arguments",
                                "text_leak_repeat": "model_textual_tool_schema",
                                "text_leak_answer": "proposal_correction_expected",
                                "text_leak_ambiguous": "model_textual_tool_schema",
                                "text_leak_after_dispatch": "model_textual_tool_schema",
                                "limit": "tool_call_limit",
                                "wrong_result": "ptr_invocation",
                                "unsupported": "model_exchange",
                                "length": "model_output_limit",
                                "initial_limit_3072": "model_output_limit",
                                "small_context": "tool_result_context_budget",
                                "think_unclosed": "model_invalid_answer_prefix",
                                "invalid_id": "proposal_call_shape",
                                "duplicate_id": "proposal_duplicate_id",
                                "agentic_duplicate_search_id": "proposal_duplicate_id",
                                "agentic_search_only_reject_ptr": "proposal_unknown_alias",
                                "agentic_legacy_alias": "proposal_unknown_alias",
                                "thinking_truncated": "model_exchange",
                                "unexpected_thinking": "model_exchange",
                                "truncated": "model_exchange",
                                "budget_2048": "model_output_limit",
                                "missing_count": "model_eval_count",
                                "invalid_count": "model_eval_count",
                                "cancel_after_tool": "tool_completed_event",
                                "timeout": "model_exchange",
                            }
                            assert f"stage={stages[scenario]} " in proc.stderr, (scenario, proc.stderr)
                            assert "private-model-error-sentinel" not in proc.stderr
                            if scenario == "unsupported":
                                assert "http=400" in proc.stderr
                    print("Mock M3.2 loop: success, unknown tool, extra arguments, call budget and invalid result passed")
                finally:
                    ollama.shutdown()
                    ollama.server_close()
                    thread.join()
        finally:
            server.shutdown()
            server.server_close()
            worker.join()


if __name__ == "__main__":
    main()
