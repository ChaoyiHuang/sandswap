# AgentScope + Sandswap over MCP

A standalone AgentScope integration with its own provisioning script, coding
fixture, task prompt, contract checks and independent acceptance checks.
All example files are contained in this directory.

## Design

`Agent → Toolkit → MCPTool → MCP Python SDK → HTTPS /mcp → tinyVM`

The agent runs outside the VM; model credentials stay in the agent process.
See the [MCP integration guide](../../docs/integration/agent-mcp.md) and
[tool reference](../../docs/reference/mcp-tools.md) for the server contract.
The integration uses the public AgentScope `MCPTool` adapter and MCP SDK
transport. At the pinned revision, AgentScope's `HttpMCPConfig` does not expose
TLS contexts or connection-pool limits, so `client.py` owns the HTTP client.
It verifies the CA and hostname, sends both authentication headers and keeps
connections open between calls (`keepalive_expiry=None`). Client lifecycle
state is independent of Sandswap's stateless server protocol.

The agent receives `sandswap_guide` instructions. MCP `isError` becomes an
AgentScope tool error; a command's nonzero `exit_code` must be checked separately.
Network errors have unknown side-effect outcomes, so mutations are not replayed
automatically. Model, MCP and HTTP clients close on exit.

## Run the complete example

Run these commands from the repository root. Prerequisites: Python 3.11+, a
healthy standalone Sandswap deployment, `output/sandctl` with administrative
access, and a registered flat template containing Python 3 and Git. Choose the
template explicitly with `--template`.
See the [bare-metal deployment script](../../deploy/baremetal/deploy-single-node.sh).
The dependency pin uses AgentScope 2.x `Agent` / `MCPTool` APIs.

### Prepare an Alpine coding template (Linux amd64)

Alpine supports this Python/Git task. Its short-shell-command timings do not
predict Python startup or import speed; compare the actual workload when
choosing between Alpine and Ubuntu. On the provisioning host, build from the
official minirootfs and import it using the
repository's template tool. The pinned archive checksum is from the
[Alpine publisher](https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/x86_64/alpine-minirootfs-3.24.4-x86_64.tar.gz.sha256).
Package versions follow the Alpine 3.24 repositories; retain the installed
package manifest with private test evidence if reproducing measurements.
Use a new build directory and template version rather than overwriting one.
The scan root below is the single-node deployer default; use your provisioning
service's configured `flat_templates` directory if it differs.

```sh
ALPINE=3.24.4
TEMPLATE=alpine-agent:$ALPINE
(
set -eu
BASE_URL=https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/x86_64
BUILD_DIR=output/agentscope-alpine-$ALPINE
mkdir "$BUILD_DIR"
curl -fsSL "$BASE_URL/alpine-minirootfs-$ALPINE-x86_64.tar.gz" -o "$BUILD_DIR/rootfs.tar.gz"
echo "cdaa38cb8de3537967ee5b6c9b6cd00cc962da2b018e6eea48696bb274923012  $BUILD_DIR/rootfs.tar.gz" | sha256sum -c -
mkdir "$BUILD_DIR/rootfs"
sudo tar -xzf "$BUILD_DIR/rootfs.tar.gz" -C "$BUILD_DIR/rootfs"
sudo cp /etc/resolv.conf "$BUILD_DIR/rootfs/etc/resolv.conf"
sudo chroot "$BUILD_DIR/rootfs" /sbin/apk add --no-cache python3 git ca-certificates
sudo truncate -s 0 "$BUILD_DIR/rootfs/etc/resolv.conf"
sudo output/template-tool import "$BUILD_DIR/rootfs" --name alpine-agent --version "$ALPINE" \
  --out /var/lib/sandswap/flat-templates
output/sandctl api template list
)
```

Wait until `alpine-agent:3.24.4` is listed. The importer supplies the Sandswap
mount skeleton and permissions; see [template import](../../docs/building/templates.md).
An existing coding template can also be supplied through `TEMPLATE`.
The host-side AgentScope Python environment below is separate from guest Python.

### 1. Install dependencies

```sh
python3 -m venv /tmp/agentscope-sandswap-venv
PY=/tmp/agentscope-sandswap-venv/bin/python
EXAMPLE=examples/agentscope
"$PY" -m pip install -r "$EXAMPLE/requirements.txt"
```

### 2. Provision fresh test resources

```sh
ROUND_DIR=output/agentscope-round-1
"$PY" "$EXAMPLE/setup.py" --template "$TEMPLATE" --output-dir "$ROUND_DIR/setup"
source "$ROUND_DIR/setup/env.sh"
```

`setup.py` creates two new agents and three new flat SandFS instances (2 vCPUs /
512 MiB each): two owned by the main agent, one by the isolation-test agent.
It seeds `fixtures/` into the empty primary workspace, creates the initial Git
commit and renders [TASK.md](TASK.md) with the new sandbox ID. It refuses to seed
a nonempty workspace and never selects an existing sandbox by name.

The output directory is private (0700); `env.sh` holds the primary agent key
(0600). The other key is used only during setup to verify a foreign-owner canary; it is
not written to `env.sh` or supplied to the coding agent. The administrative
CLI may cache created keys in `run/agents.json`. `resources.json`
records created IDs as provisioning proceeds, including partial failures.
Use a new `ROUND_DIR` for each run. `--template` is required. Optional setup flags:
`--sandctl`, `--mcp-url`, `--ca` (see `setup.py --help`).

### 3. Check MCP behavior and the failing baseline

```sh
"$PY" "$EXAMPLE/check.py" --output-dir "$ROUND_DIR/contract" --samples 100
"$PY" "$EXAMPLE/verify.py" --output "$ROUND_DIR/before.json"
```

`check.py` exercises MCP tool behavior, TLS/authentication, isolation, text/binary
files, background completion/kill/lease expiry, reconnect persistence, and two
100-sample sequential command-latency series. `--samples` accepts 1–1000; the
held lease scales with the sample count (up to 2000 seconds, subject to the
server background-lease cap), and an expired hold fails explicitly. It writes a unique
`agentscope-check-*` directory and removes it on success. If it fails, inspect
that directory or start a fresh round before coding acceptance.

`verify.py` confirms that the independent fixture starts with five tests and
three failures. The task is to fix addition and Fibonacci without changing tests.

### 4. Run the real model and independently accept the result

```sh
export MODEL_API_KEY='<model key>'
export MODEL_BASE_URL=https://open.bigmodel.cn/api/paas/v4
export MODEL_NAME=glm-5.3-flash
# Optional, GLM-specific: omit for providers that do not support this field.
export MODEL_EXTRA_BODY='{"thinking":{"type":"disabled"}}'
"$PY" "$EXAMPLE/run.py" --task "$ROUND_DIR/setup/task.md" --output-dir "$ROUND_DIR/agent"
"$PY" "$EXAMPLE/verify.py" --baseline "$ROUND_DIR/before.json" --output "$ROUND_DIR/after.json"
```

The generated task requires MCP discovery, file inspection, observing failing
tests, code repair, successful tests and a `fix calc` commit. `run.py` accepts
only a completed agent loop with successful Sandswap-only tool calls.
`verify.py` separately requires five passing tests with none skipped, the same test-file SHA-256,
independent function edge cases, exactly one child commit of the baseline
(`fix calc`, only `calc/core.py`, the required Git identity), and a clean
worktree. The model's final prose is not acceptance evidence.

### 5. Keep evidence private and clean up

Raw model/tool events and results stay under `ROUND_DIR` (Git-ignored under
`output/`). Publish only a sanitized summary. Delete the SandFS IDs recorded in
`resources.json` with `output/sandctl api sandfs delete <sandfs-id>`, then the
agent IDs with `output/sandctl api agent delete <agent-id>`. Remove `env.sh` and
unset `MODEL_API_KEY` and `SANDSWAP_API_KEY` after use. Restore any host services
temporarily stopped for a dedicated test deployment.

## Scope and compatibility

- Use a strict-TLS-compatible certificate chain and a server that returns
  HTTP 401 for missing/invalid API keys. See [TLS certificates](../../docs/deployment/install-baremetal.md#9-tls-certificates)
  and [MCP authentication](../../docs/integration/agent-mcp.md#1-endpoint-and-transport).
  TLS verification remains enabled.
- `MODEL_EXTRA_BODY` is an optional JSON object passed to the model endpoint;
  it defaults to `{}`. Only opt in to fields supported by that provider.
- Both latency series use an established HTTPS connection. A background lease
  keeps the SandFS mounted; without it, reuse depends on the gateway sticky
  window. A warm connection alone does not prove a warm SandFS. Neither series
  measures VM boot time. Compare templates on the same host and runtime, and
  check mount counters when distinguishing warm execution from remounts.
- MCP SDK 2.3.0 rejects cross-origin redirects even with `follow_redirects=True`.
  This example validates one gateway, not multi-gateway routing, node failover
  or cluster load. No K8s integration is involved.

Generated reports and raw events remain outside Git.

## References

- [AgentScope MCP documentation](https://docs.agentscope.io/latest/en/building-blocks/tool/overview)
- [Reviewed MCP client source](https://github.com/agentscope-ai/agentscope/blob/b76f2726751e774541ece42256def65c247d4131/src/agentscope/mcp/_mcp_client.py)
- [Reviewed MCPTool adapter](https://github.com/agentscope-ai/agentscope/blob/b76f2726751e774541ece42256def65c247d4131/src/agentscope/tool/_adapters.py)
- [Sandswap MCP contract](../../docs/integration/agent-mcp.md)
