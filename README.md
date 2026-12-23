# Pika ML Relay

Pika ML Relay (PMR) is the C11 inference relay for Pika Cloud, built with [facil.io](https://facil.io). It relays Ollama inference, handles session context, and supports the Execution V1 knowledge-provider contract.

Under M3, tools run exclusively in Pika Tool Runtime (PTR), not in PMR. PMR does not download user scripts or execute local Python tools. The M3.1 adapter supports an operator-only fixture over mTLS; model-directed tool dispatch requires the M3.2 authorization and execution contract.

See [PTR integration](docs/ptr-integration.md), [M3.2.1 stabilization and metrics](docs/m3.2.1-stabilization.md), and [Swarm deployment](deploy/pmr-stack.yaml).

## Container logging

PMR application logging is console-only: TRACE/DEBUG/INFO go to stdout,
WARN/ERROR/FATAL to stderr. The existing `-llog` threshold is unchanged
(default INFO, image uses DEBUG); `-q` explicitly suppresses PMR application
logs and is no longer forced on by default. facil.io/request logging has its
own verbosity setting. Docker's existing json-file driver and rotation
options remain authoritative. Remove any `/app/log` or historical log mount
from your service definition when upgrading; no log directory is needed.
Keep old logs separately until any retention/export requirement is satisfied.
Use `docker service logs --tail 100 -f <stack>_pmr` or
`docker logs <container>` to inspect diagnostics and execution metrics.
