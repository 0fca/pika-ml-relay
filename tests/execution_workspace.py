"""Exercise real HTTPS provider retrieval in preparation, without private data."""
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

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if self.headers["Authorization"] == "Bearer lg1.opaque":
                evidence = {"source": "fixture", "title": "Synthetic document", "text": "The login is test333.",
                            "resourceId": "00000000-0000-0000-0000-000000000003",
                            "dependencyId": "00000000-0000-0000-0000-000000000004", "locator": "page 1"}
                if request["question"] == "Invalid dependency":
                    evidence["dependencyId"] = "invalid"
                elif request["question"] == "Wrong resource":
                    evidence["resourceId"] = "00000000-0000-0000-0000-000000000099"
                elif request["question"] == "Missing locator":
                    del evidence["locator"]
                elif request["question"] == "Legacy":
                    del evidence["dependencyId"]
                    del evidence["locator"]
                data = json.dumps({"evidence": [evidence], "retrievalComplete": True}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            assert self.headers["Authorization"] == "Bearer ng1.opaque"
            if request["question"] == "What is the login?":
                data = json.dumps({"evidence": [{"source": "fixture", "title": "Synthetic note",
                    "text": "The login is test333."}], "retrievalComplete": True}).encode()
            else:
                assert request["question"] == "Count occurrences of 3 in the login"
                data = b'{"evidence":[],"retrievalComplete":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(p / "cert.pem", p / "key.pem")
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            subprocess.run([sys.argv[1]], check=True, env={**os.environ,
                "PMR_TEST_PROVIDER_URL": f"https://localhost:{server.server_port}/evidence",
                "PMR_PROVIDER_CA_FILE": str(p / "cert.pem")})
        finally:
            server.shutdown()
            worker.join()
