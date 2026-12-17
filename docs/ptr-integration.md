# M3.1 PTR client candidate

Baseline: PMR main 73b1d4d82e2e4e44d0e9d30f521d027e1620eeab,
PTR protocol v1 (fixture.text_stats@1). No model or end-user execution route.
No PMR fallback to local scripts on a PTR error. The fixture-only API and
operator driver are synchronous and must run off event-loop threads. The
caller owns its deadline, cancellation flag, IDs and result memory.
Transport abort closes the request; an independent caller can explicitly
cancel a known request ID via ptr_cancel. Never retry ambiguous dispatch.

## Deploy
Use deploy/pmr-stack.yaml with an existing application overlay (reachable
Ollama and providers), existing backend execution secret, and test-only
PTR client credentials. PMR no longer downloads or executes local tools. Do not mount old script
directories or share tools with PTR. M3.1 still uses test-only credentials;
this is not a claim of production security.

Keep PMR_PTR_ENABLED=false for baseline tests. The adapter is linked into PMR
but is deliberately not dispatched from inference; only ptr-smoke calls it:
on the Swarm node hosting PMR, with the candidate image deployed and the
secrets present:
    docker exec -e PMR_PTR_ENABLED=true CONTAINER_ID /app/tmp/ptr-smoke

It discovers the approved capability, executes a fixed synthetic text
fixture (expected bytes=7 codePoints=3 lines=2), and cancels its known
terminal request ID. It does not expose a route, read stdin or accept model
input. No sensitive payload is logged. A success is transport/fixture
evidence, not proof of kernel containment; operator still must validate PTR
worker sandbox and service controls.

Config: PMR_PTR_URL must be an HTTPS DNS origin without a path; dedicated
PMR_PTR_CA_FILE, PMR_PTR_CLIENT_CERT, PMR_PTR_CLIENT_KEY regular readable files;
PMR_PTR_CONNECT_TIMEOUT_MS 1..3000 default 1000;
PMR_PTR_REQUEST_TIMEOUT_MS 1..15000 default 7000. Invalid/missing enabled
config leaves adapter disabled. TLS 1.3, hostname/peer verification, no
redirects/proxies, response cap 8192, caller deadline and cancellation.
No auto-retries. Only fixed ASCII schema replies are accepted: escaped
reply strings are intentionally rejected in this narrow v1 parser (the
current Go server emits plain ASCII identifiers); this is not a general
JSON client. Input text is strictly UTF-8 checked and JSON escaped.

## Local verification
    make test/ptr
Development workspace: Debian 13 AMD64, libcurl 8.14.1; direct C11
warning-as-error build and parser/UTF8/serialization unit tests passed;
ASan/UBSan passed with leak detection disabled (workspace LeakSanitizer
cannot run). Loopback TLS 1.3 mock requires client cert; fixture discovery,
execution, terminal cancel, malformed duplicate/oversize/wrong IDs/wrong
result, wrong CA, server hostname, mismatched key and disabled config
tested. No actual Swarm or PMR binary build in this workspace (Docker and
json-c development headers absent); full make, existing structured
execution tests, live two-service check, active cancellation under load,
benchmark and regression acceptance remain operator/CI work.

Rollback: keep PMR_PTR_ENABLED=false and use previous known-good PMR image;
remove PTR client secrets/network from ordinary deployment until appropriate.
No migration, no state changes, no merge/deploy performed by this change.

## 2026-12-17 operator verification

Operator confirmed ordinary Workspace chat working after Swarm migration.
Operator ran the C fixture driver inside deployed PMR with PTR enabled and
reported exactly:

```text
PTR smoke cancel: ok
fixture: bytes=7 codePoints=3 lines=2
```

This confirms positive live discovery, mTLS, execution, exact typed result and
terminal cancellation acknowledgement. Deployed image digests have not been
reported; live negative cases, active cancel/disconnect, resource/load checks
and legacy isolation are not yet accepted. CI run 50046160083 built PMR image
and passed PTR unit/mock mTLS; structured execution test could not link
OPENSSL_cleanse. Added missing -lcrypto to that existing test target.

When enabled, PMR's startup now performs bounded authenticated discovery and
logs a classified readiness result. Failure does not prevent legacy inference;
no model tools are advertised or dispatched. Do not equate this diagnostic
with live authorization or continued readiness.

Additional operator-only live protocol test (no inference, synthetic data):

    docker exec CONTAINER_ID python3 /app/tests/ptr_acceptance.py

Or from the feature branch checkout on the PMR host, even before rebuilding:

    docker exec -i CONTAINER_ID python3 - < tests/ptr_acceptance.py

This includes missing client certificate, mismatched server hostname, five
contract vectors plus the boundary, malformed/oversize requests, unknown
version/tool, duplicate ID, expired/excessive deadline and cancellation
acknowledgement. It does not exercise active cancellation, capacity or kernel
confinement. Python syntax checked; live execution pending operator output.

M3.2 remains behind acceptance and an explicit caller/agent tool policy.
No frontend or agent-facing changes in M3.1.

## M3 migration: no local execution fallback

Operator confirmed that the Swarm deployment intentionally does not mount old
script directories. PMR removes local download, subprocess execution, memory
script dispatch and tool-result follow-up code. Ordinary inference is preserved;
/chat/message rejects X-Tool, nonempty tool definitions/calls and tool-role
messages with HTTP 400. Empty/null tool metadata is stripped; the historical
X-Memory header has no effect. Unexpected complete tool responses are rejected
on inference-only routes. The old raw SSE parser is not itself a security
boundary: there is no local dispatch path, even if a record is fragmented.
The /chat/execute M3.2 tool authorization and dispatch loop is not implemented
by this removal. PTR errors never invoke local tools. Python in the image is
retained only for operator diagnostics and the existing health check.

## M3.2 candidate

The authenticated Execution V1 envelope accepts exactly one optional toolScope:
mode readOnly, toolId fixture.text_stats, toolVersion 1. The API owns caller,
agent revision and registry approval; PMR independently validates the exact
fixed capability and model arguments. The ordinary and NoteAsk routes never
advertise tools. Sequential calls only, maximum three calls and four model
rounds; one shared monotonic deadline and cumulative eval_count/output budget.
No partial model output or failed tool data is delivered as an answer. Tool
status events provide fixed identifiers and validated numeric counts only.
The concise tool-capable mode uses ordinary prose, not the NoteAsk citation
schema; evidence remains separately reported. Model round responses are bounded
at 64 KiB. No retries; cancel known IDs on ambiguous disconnect/transport failure.
The test-only Ollama endpoint override is excluded from production compilation.

Deploy PMR first, then the Chat M3.2 candidate only after remaining M3.1 live
negative and isolation acceptance. The API's exact approval mapping is described
in pika-chat docs/m3.2-readonly-tools.md. No actual Swarm or Ollama acceptance
is claimed by CI mock tests.
