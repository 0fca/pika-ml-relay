"""Operator-only live PTR v1 acceptance tests, using synthetic data.

Run inside the test PMR container. No model calls, no production data, no
credential output. The positive C driver remains the primary adapter check.
"""
import http.client
import json
import os
import re
import socket
import ssl
import time
import uuid

LIMIT = 8192
TIMEOUT = 8


class AcceptanceError(Exception):
    pass


def require(condition, label):
    if not condition:
        raise AcceptanceError(label)


def config():
    require(os.environ.get("PMR_PTR_ENABLED") == "true", "PTR must be enabled")
    origin = os.environ.get("PMR_PTR_URL", "")
    match = re.fullmatch(r"https://([a-zA-Z0-9.-]+)(?::([0-9]{1,5}))?", origin)
    require(match is not None, "invalid origin")
    port = int(match.group(2) or 443)
    require(1 <= port <= 65535, "invalid port")
    return match.group(1), port


def context(client=True):
    ctx = ssl.create_default_context(cafile=os.environ["PMR_PTR_CA_FILE"])
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    if client:
        ctx.load_cert_chain(os.environ["PMR_PTR_CLIENT_CERT"],
                            os.environ["PMR_PTR_CLIENT_KEY"])
    return ctx


def call(host, port, ctx, method, path, body=None):
    if isinstance(body, dict):
        body = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode()
    conn = http.client.HTTPSConnection(host, port, timeout=TIMEOUT, context=ctx)
    try:
        conn.request(method, path, body=body, headers={"Content-Type": "application/json"})
        response = conn.getresponse()
        raw = response.read(LIMIT + 1)
        require(len(raw) <= LIMIT, "oversized response")
        require(response.getheader("Content-Type") == "application/json",
                "unexpected response content type")
        return response.status, json.loads(raw)
    finally:
        conn.close()


def request(text="", **overrides):
    result = dict(protocolVersion=1, requestId=str(uuid.uuid4()),
                  correlationId=str(uuid.uuid4()), toolId="fixture.text_stats",
                  toolVersion=1, deadlineUnixMs=int(time.time()*1000)+6000,
                  arguments={"text": text})
    result.update(overrides)
    return result


def error(response, status, code, label):
    actual, payload = response
    require(actual == status and payload.get("errorCode") == code, label)
    require(payload.get("result") is None, label + ": unexpected result")
    print("PASS", label)


def main():
    host, port = config()
    ctx = context()
    get = lambda path: call(host, port, ctx, "GET", path)
    post = lambda path, body: call(host, port, ctx, "POST", path, body)
    execute = "/internal/v1/execute"
    capabilities = "/internal/v1/capabilities"
    status, data = get(capabilities)
    require(status == 200 and data.get("protocolVersion") == 1
            and len(data.get("capabilities", [])) == 1
            and data["capabilities"][0].get("toolId") == "fixture.text_stats"
            and data["capabilities"][0].get("toolVersion") == 1,
            "capability discovery")
    print("PASS capability discovery")
    # No client identity: TLS handshake/read must be rejected.
    try:
        call(host, port, context(False), "GET", capabilities)
    except (ssl.SSLError, ConnectionResetError, http.client.RemoteDisconnected):
        print("PASS missing client certificate rejected")
    else:
        raise AcceptanceError("missing client certificate accepted")
    # Same actual destination, deliberately wrong expected server name.
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as raw:
            with ctx.wrap_socket(raw, server_hostname="ptr-wrong-host.invalid"):
                raise AcceptanceError("wrong server hostname accepted")
    except ssl.SSLCertVerificationError:
        print("PASS wrong server hostname rejected")

    for name, text, expected in (
        ("empty", "", (0, 0, 0)),
        ("ASCII", "Pika Cloud", (10, 10, 1)),
        ("Unicode", "Ł😀\n", (7, 3, 2)),
        ("CRLF", "a\r\nb\n", (5, 5, 3)),
        ("literal metacharacters", "$(whoami)", (9, 9, 1)),
        ("4096-byte boundary", "x"*4096, (4096, 4096, 1)),
    ):
        q = request(text)
        status, result = post(execute, q)
        require(status == 200 and result.get("status") == "ok"
                and result.get("requestId") == q["requestId"]
                and result.get("correlationId") == q["correlationId"]
                and result.get("toolId") == q["toolId"]
                and result.get("toolVersion") == 1
                and result.get("result") == dict(zip(
                    ("utf8Bytes", "codePoints", "lineCount"), expected)),
                name)
        print("PASS fixture", name)

    q = request("duplicate")
    status, _ = post(execute, q)
    require(status == 200, "duplicate setup")
    q["deadlineUnixMs"] = int(time.time()*1000)+6000
    error(post(execute, q), 409, "DUPLICATE_REQUEST", "duplicate ID")
    status, data = post(f"/internal/v1/executions/{q['requestId']}/cancel", b"")
    require(status == 200 and data.get("requestId") == q["requestId"]
            and data.get("accepted") is True, "terminal cancel acknowledgement")
    print("PASS terminal cancel acknowledgement")
    error(post(f"/internal/v1/executions/{uuid.uuid4()}/cancel", b""),
          404, "NOT_FOUND", "unknown cancel ID")
    error(post(execute, request(toolVersion=2)), 404, "UNKNOWN_TOOL", "unknown version")
    error(post(execute, request(toolId="fixture.unknown")), 404, "UNKNOWN_TOOL",
          "unknown tool")
    error(post(execute, request(deadlineUnixMs=int(time.time()*1000)-1000)),
          400, "INVALID_DEADLINE", "expired deadline")
    error(post(execute, request(deadlineUnixMs=int(time.time()*1000)+60000)),
          400, "INVALID_DEADLINE", "excessive deadline")
    error(post(execute, request("x"*4097)), 400, "INVALID_REQUEST", "oversize argument")
    error(post(execute, request(arguments={"text": "test", "path": "/tmp/test"})),
          400, "INVALID_REQUEST", "extra argument field")
    error(post(execute, request(arguments={"text": 1})), 400, "INVALID_REQUEST",
          "wrong argument type")
    error(post(execute, b'{"protocolVersion":1,"protocolVersion":1}'),
          400, "INVALID_REQUEST", "duplicate JSON key")
    error(post(execute, b"{" + b" "*16384), 413, "BODY_LIMIT", "body limit")
    print("Live protocol acceptance passed (does not test active cancellation, capacity or kernel isolation).")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        # Never echo HTTP payloads, exception details, paths or credentials.
        print("FAIL:", str(exc) if isinstance(exc, AcceptanceError) else type(exc).__name__)
        raise SystemExit(1)
