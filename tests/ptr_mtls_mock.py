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
                             inputSchema={"text":"string"},
                             resultSchema={"utf8Bytes":"integer","codePoints":"integer","lineCount":"integer"}),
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
                assert q["arguments"]["text"] == "Ł😀\n"
                assert q["toolId"] in ("fixture.text_stats", "fixture.text_reverse")
                response = {k: q[k] for k in ("protocolVersion", "requestId",
                    "correlationId", "toolId", "toolVersion")}
                response.update(status="ok", errorCode=None, retryable=False,
                                result=dict(utf8Bytes=7, codePoints=3, lineCount=2))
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
                        assert q["stream"] is False
                        assert q["think"] is False
                        self.server.rounds += 1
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
                            tool["arguments"]["url"] = "https://invalid.example"
                        if self.server.scenario == "multi" and self.server.rounds == 2:
                            tool["name"] = "ptr_tool_2"
                        if self.server.rounds == 1 or self.server.scenario == "limit" or (self.server.scenario == "multi" and self.server.rounds == 2):
                            message = {"role": "assistant", "content": "",
                                       "tool_calls": [{"function": tool}]}
                        else:
                            reply = q["messages"][-1]
                            assert reply["role"] == "tool"
                            if self.server.scenario == "multi":
                                assert reply["tool_name"] == "ptr_tool_2"
                                assert json.loads(reply["content"]) == {"reversed": "\n😀Ł"}
                                assert q["options"]["num_predict"] == 1004
                            else:
                                assert reply["tool_name"] == "ptr_tool_1"
                                assert json.loads(reply["content"]) == dict(utf8Bytes=7, codePoints=3, lineCount=2)
                                assert q["options"]["num_predict"] == 1014
                            content = "Verified answer"
                            if self.server.scenario == "think_prefix":
                                content = "<think>private-reasoning-sentinel</think>\n\n" + content
                            elif self.server.scenario == "think_close":
                                content = "</think>\n\n" + content
                            elif self.server.scenario == "think_unclosed":
                                content = "<think>private-reasoning-sentinel"
                            message = {"role": "assistant", "content": content}
                        result = json.dumps(dict(message=message, done=True,
                                                 done_reason="length" if self.server.scenario == "length" else "stop",
                                                 eval_count=10)).encode()
                        self.send_response(200)
                        self.send_header("Content-Length", str(len(result)))
                        self.end_headers()
                        self.wfile.write(result)

                ollama = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Ollama)
                thread = threading.Thread(target=ollama.serve_forever, daemon=True)
                thread.start()
                try:
                    for scenario, expected, calls in (("normal", True, 1), ("multi", True, 2), ("stale", False, 0),
                        ("unknown", False, 0), ("extra", False, 0), ("limit", False, 3),
                        ("wrong_result", False, 1), ("unsupported", False, 0), ("length", False, 0), ("small_context", False, 0),
                        ("think_prefix", True, 1), ("think_close", True, 1), ("think_unclosed", False, 1)):
                        ollama.scenario = scenario
                        ollama.rounds = 0
                        server.executions = 0
                        server.bad = scenario if scenario in ("wrong_result", "stale") else None
                        proc = subprocess.run([str(Path(sys.argv[2]).resolve())],
                            env=env | {"PMR_TEST_OLLAMA_URL": f"http://127.0.0.1:{ollama.server_port}/api/chat"} |
                                ({"PMR_TEST_SMALL_CONTEXT": "1"} if scenario == "small_context" else {}),
                            capture_output=True, text=True, timeout=15)
                        assert (proc.returncode == 0) == expected, (scenario, proc.stdout, proc.stderr)
                        assert server.executions == calls, (scenario, server.executions)
                        assert ("usermessage-chk" in proc.stdout) == expected, (scenario, proc.stdout)
                        assert "private-reasoning-sentinel" not in proc.stdout + proc.stderr
                        if expected:
                            assert '"status":"completed"' in proc.stdout
                            assert "Verified answer" in proc.stdout
                            assert "</think>" not in proc.stdout
                        else:
                            stages = {
                                "stale": "capability_pin_mismatch",
                                "unknown": "proposal_unknown_alias",
                                "extra": "proposal_arguments",
                                "limit": "tool_call_limit",
                                "wrong_result": "ptr_invocation",
                                "unsupported": "model_exchange",
                                "length": "model_output_limit",
                                "small_context": "tool_result_context_budget",
                                "think_unclosed": "model_invalid_answer_prefix",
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
