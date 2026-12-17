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
                if self.path.endswith("/cancel"):
                    assert not body
                    return self.respond(dict(protocolVersion=1,
                        requestId=self.path.split("/")[-2], accepted=True))
                assert self.path == "/internal/v1/execute"
                q = json.loads(body)
                assert q["arguments"]["text"] == "Ł😀\n"
                assert q["toolId"] == "fixture.text_stats"
                response = {k: q[k] for k in ("protocolVersion", "requestId",
                    "correlationId", "toolId", "toolVersion")}
                response.update(status="ok", errorCode=None, retryable=False,
                                result=dict(utf8Bytes=7, codePoints=3, lineCount=2))
                if self.server.bad == "wrong_result":
                    response["result"]["codePoints"] = 4
                if self.server.bad == "wrong_id":
                    response["requestId"] = "11111111-1111-1111-1111-111111111111"
                self.respond(response)

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.bad = None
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
        finally:
            server.shutdown()
            server.server_close()
            worker.join()


if __name__ == "__main__":
    main()
