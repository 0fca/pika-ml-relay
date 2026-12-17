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
PTR client credentials. Test credentials must not be accessible to untrusted
legacy tool execution. Existing PMR runs as root and has legacy local tool
execution: a root child can read its mounted secrets. Do not mount production
PTR credentials alongside untrusted legacy scripts; separate/confine those
workloads before enabling ordinary agents. Do not use the test stack as a
claim of production security.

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
