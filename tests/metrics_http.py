"""Exercise the actual monitoring listener without starting Redis or Ollama."""
import os
import socket
import subprocess
import sys
import time
from urllib.request import build_opener, ProxyHandler

opener = build_opener(ProxyHandler({}))
from urllib.error import HTTPError, URLError

def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return str(sock.getsockname()[1])

def get(port, path):
    try:
        with opener.open(f"http://127.0.0.1:{port}{path}", timeout=0.5) as reply:
            return reply.status, reply.read().decode(), reply.headers.get("Content-Type")
    except HTTPError as exc:
        return exc.code, "", ""

for flags in range(4):
    app, metrics = free_port(), free_port()
    while app == metrics:
        metrics = free_port()
    env = os.environ | {
        "PMR_TEST_APP_PORT": app, "PMR_METRICS_PORT": metrics, "PMR_METRICS_BIND": "127.0.0.1",
        "PMR_EXECUTION_METRICS_LOG_ENABLED": str(bool(flags & 1)).lower(),
        "PMR_PROMETHEUS_METRICS_ENABLED": str(bool(flags & 2)).lower(),
        "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1",
    }
    proc = subprocess.Popen([sys.argv[1]], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        for attempt in range(100):
            assert proc.poll() is None
            try:
                assert get(app, "/metrics")[0] == 404
                break
            except (URLError, TimeoutError):
                time.sleep(0.05)
        else:
            raise AssertionError("application listener not ready")
        if flags & 2:
            status, body, content_type = get(metrics, "/metrics")
            assert status == 200 and "version=0.0.4" in content_type
            assert 'pmr_execution_evidence_bytes_count{phase="turn",outcome="ok"} 1' in body
            assert get(metrics, "/chat/execute")[0] == 404
        else:
            try:
                get(metrics, "/metrics")
            except (URLError, TimeoutError):
                pass
            else:
                raise AssertionError("disabled exporter is reachable")
    finally:
        proc.terminate()
        try:
            stdout, stderr = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            stdout, stderr = proc.communicate()
        if proc.returncode not in (0, -15):
            print(stdout, stderr, file=sys.stderr)
    assert ("execution_metric " in stdout) == bool(flags & 1), stdout
    assert "execution_metric " not in stderr, stderr
print("Metrics HTTP listener and four independent switch combinations passed")
