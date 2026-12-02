# Claude Code runs its whole coding loop inside Sandswap

Claude Code runs on **your** machine and connects to Sandswap's MCP server
(`POST /mcp`). It does a real coding task — run a failing test suite, fix
the code, re-run, commit — **entirely inside a SandFS sandbox** on a tinyVM.
The project's `.claude/settings.json` denies the local `Bash`, `Write` and
`Edit` tools, so every command goes through the `execute` tool and every
file change through the `file_*` tools: nothing it does touches your
machine.

The sandbox is the **stock `ubuntu:<release>` template** the deployer
registers from `build.sh ubuntu-rootfs` — Ubuntu 24.04 with a general
coding toolchain (python3 + pip/venv, git, make, curl, unzip, procps). No
OCI image, no custom template: Claude Code clones, edits, tests and commits
out of the box.

This example has two points. The first is the wiring: a Claude Code →
Sandswap integration is **one `.mcp.json` file**. The second is efficiency:
what a tool call costs and how to make an agent's loop fast — measured on
this exact setup, in [Step 9](#step-9--see-where-the-time-went).

```text
 Claude Code (your machine)                Sandswap (one node)
 ┌──────────────────────────┐   MCP     ┌─────────────────────────────────┐
 │ .mcp.json → localhost:3000/mcp ─────▶│ gateway ──▶ sandlot ──▶ tinyVM  │
 │ .claude/settings.json    │  HTTPS    │              SandFS  ◀─ ubuntu  │
 │  Bash/Write/Edit: denied │           │              /workspace (persist)│
 └──────────────────────────┘           └─────────────────────────────────┘
```

## What is here

| File | Role |
|------|------|
| `README.md` | this walkthrough — every step is a copy-paste command |
| `.mcp.json` | project MCP config: Streamable HTTP server `sandswap`, URL from `${CLAUDE_CODE_SANDBOX_MCP_URL}` (TLS localhost default) and `${CLAUDE_CODE_SANDBOX_API_KEY}` in both auth headers |
| `.claude/settings.json` | auto-approves the project MCP server + its tools; denies local `Bash`/`Write`/`Edit`/`NotebookEdit` |
| `TASK.md` | the coding task to give Claude Code, written to exercise the efficient pattern |
| `seed.sh` | puts TASK.md's failing project into the sandbox's `/workspace` (step 6) |
| `lib.sh` | `sx_exec`: run a command in the sandbox through `sandctl`, retrying the gateway's retryable busy states |
| `setup.sh` | does steps 3–5 in one command and writes `.env.sh` |
| `analyze_session.py` | after the run: rebuilds the turn from Claude Code's own transcript as thinking→tool rounds, and splits the time into LLM / tools / Sandswap |

## Step 0 — Before you start

**Where to run what.** You need two ordinary terminals and one Claude Code
window — three separate programs, none nested:

| Window | What it is | Used for |
|---|---|---|
| **Terminal A** | a normal system terminal | `sandctl`, `seed.sh`, and *launching* `claude` in step 7 |
| **Claude Code** | the interactive UI terminal A launches in step 7 | step 8 only: give the task, watch the tool calls |
| **Terminal B** | a second normal terminal | step 8, verifying from outside while Claude Code stays open; step 9, if you run the analyzer from here |

> **Do not run any command below inside an existing Claude Code session —
> and above all not `claude`.** That is Claude Code inside Claude Code; it
> hangs. Copy every command into your own terminal instead.

**Get Sandswap — two ways.** Every command below runs from the **Sandswap
root** and uses the artifacts under `output/`; pick one way, the steps are
the same from either:

| Way | Sandswap root | Build |
|---|---|---|
| **A. Release package** — everything prebuilt, no toolchain | the extracted `sandswap-<ver>-linux-amd64/` | none (`build/` is not shipped) |
| **B. Source checkout** — you build it | the repository root | `build.sh all` |

**A. Release package** — download, verify, extract, as in the repository
README's [quick start](../../README.md#quick-start):

```bash
# resolve the latest release tag (or pin one, e.g. VER=v0.1.0)
VER=$(curl -fsSL -o /dev/null -w '%{url_effective}' \
    https://github.com/ChaoyiHuang/sandswap/releases/latest | awk -F/ '{print $NF}')
echo "latest release: ${VER}"

# download + verify + extract
curl -fLO "https://github.com/ChaoyiHuang/sandswap/releases/download/${VER}/sandswap-${VER}-linux-amd64.tar.gz"
curl -fLO "https://github.com/ChaoyiHuang/sandswap/releases/download/${VER}/SHA256SUMS"
sha256sum -c SHA256SUMS
tar xzf "sandswap-${VER}-linux-amd64.tar.gz" && cd "sandswap-${VER}-linux-amd64"
```

**B. Source checkout** — clone, install the toolchain, build:

```bash
git clone https://github.com/ChaoyiHuang/sandswap.git
cd sandswap
sudo bash build/install-deps.sh    # one-time toolchain
sudo bash build/build.sh all       # kernel → warden → initramfs → vmm → go (+ rootfs chroot)
```

**Prerequisites.** A KVM host (`/dev/kvm`, `/dev/vhost-vsock`); the
`claude` CLI installed and logged in (`claude --version`). Build
prerequisites for B: [Building](../../docs/building/index.md). Source
checkout only — if the source changed since the last build:

```bash
bash build/build.sh check            # all [FRESH] → nothing to do
sudo bash build/build.sh all         # otherwise; the Ubuntu template layer needs root
```

(Go-only changes: `bash build/build.sh go` is enough.)

## Step 1 — Start from a clean slate, then deploy

Whatever state the host is in — fresh boot, an old deployment, a demo left
halfway — begin by uninstalling, so every later step shows a known state.

**Disk first** (the deployer's preflight needs ≥1500 MB free on `/var/lib`,
or it refuses):

```bash
df -h /var/lib | tail -1
```

Short on space, clear in this order (none of it touches `output/` or the
kernel):

```bash
go clean -cache                     # Go build cache, typically 1–2 GB
sudo journalctl --vacuum-size=50M   # system journal
sudo apt-get clean                  # apt package cache
```

**Uninstall:**

```bash
sudo bash deploy/baremetal/uninstall.sh
```

Expected last line: `✓ Environment is clean`. This stops and removes every
unit, detaches vsockguard, and deletes `/etc/sandswap`, `/var/lib/sandswap`
(**all agent and sandbox data**) and the logs.

**Deploy:**

```bash
sudo bash deploy/baremetal/deploy-single-node.sh --skip-build
```

Success is the last line `Sandswap single-node deployment complete!`. The
deployer prepares the host (service identities, udev, sysctls), **attaches
vsockguard itself**, mints the certificates, stages the two templates
(`rootfs:v1` busybox, `ubuntu:24.04` with the coding toolchain), installs and
starts `sandswap-gateway` + `sandswap-sandlot`, waits for the pool, and
writes `/etc/sandswap/sandctl.env` and `mcp-instructions.md`. Drop
`--skip-build` to build first. `--no-tls` makes the HTTP listeners plaintext
(see [Variants](#variants)).

If preflight reports `[BLOCK]`:

| Blocker | Fix |
|---|---|
| `only NNNMB free on /var/lib filesystem` | clear disk as above |
| `orphan sandswap processes survived cleanup` | uninstall again, then retry |

> Do not combine the deploy and a `systemctl … sandswap-sandlot` check in
> one command line: an older preflight mistook the launching shell (whose
> argv merely mentions the names) for its own orphan. This tree identifies
> processes by executable; on an older one, run the two as separate commands.

## Step 2 — Check the stack and the template

```bash
systemctl is-active sandswap-gateway sandswap-sandlot
for i in $(seq 1 24); do output/sandctl pool 2>&1 | grep -qE 'clean 3 / total 3' && break; sleep 5; done
output/sandctl pool | head -1
output/sandctl health-all
output/sandctl api template list
```

Expected: `active active`; the pool line `clean 3 / total 3 / in-use 0`
(first boot 10–20 s); all four probes `HTTP 200`; templates `rootfs:v1` and
`ubuntu:24.04`.

## Step 3 — Create an agent

```bash
output/sandctl --raw api agent create --name claude-code
```

```json
{"agent_id": "agent-0d4f8c21", "api_key": "sk-sandswap-agent-…", "name": "claude-code"}
```

The key is shown once (it is also cached in `run/agents.json` for
`sandctl`). Export it for Claude Code:

```bash
export CLAUDE_CODE_AGENT_ID=agent-0d4f8c21          # from the output above
export CLAUDE_CODE_SANDBOX_API_KEY=sk-sandswap-agent-…      # from the output above
```

> The variables carry a `CLAUDE_CODE_SANDBOX_` prefix on purpose. A generic
> name like `SANDSWAP_API_KEY` would collide: `sandctl` reads that one from
> the environment for **every** `--agent` call, so a key exported for this
> example would silently hijack all your other `sandctl` usage.

## Step 4 — Create the SandFS

```bash
output/sandctl --raw api sandfs create --agent "$CLAUDE_CODE_AGENT_ID" \
    --name claude-code --template ubuntu:24.04 --mode flat --vcpus 2 --memory-mb 512
```

`--mode flat` copies the template into a private, writable volume — that
is what lets the sandbox `apt install`/`pip install` and `git commit`.
Note the `sandfs_id`:

```bash
export CLAUDE_CODE_SANDFS_ID=sandfs-…               # from the output above
```

## Step 5 — Look inside the sandbox, and see what a call costs

```bash
output/sandctl api execute --agent "$CLAUDE_CODE_AGENT_ID" --sandfs "$CLAUDE_CODE_SANDFS_ID" \
    --language shell --code 'python3 --version && git --version && make --version | head -1'
```

Expected: Python 3.12, git 2.43, GNU Make 4.3, running in the tinyVM. Look
at `exec_duration_ns` in the response — then compare with the cheapest
possible call:

```bash
output/sandctl api execute --agent "$CLAUDE_CODE_AGENT_ID" --sandfs "$CLAUDE_CODE_SANDFS_ID" \
    --language shell --code 'true'
```

The second call is several times cheaper, on the identical Sandswap path.
That difference is **process startup inside the guest** (the interpreters
and tools the first call starts), not Sandswap — and it is the whole story
of making an agent fast here (Step 9).

## Step 6 — Seed the demo task

```bash
bash examples/claude-code/seed.sh
```

This resets `/workspace` to a small Python package whose suite fails on two
bugs in `calc/core.py`, committed on `main`. The tail of the output shows
the failures — that is the state Claude Code starts from. Idempotent: rerun
it any time to reset.

## Step 7 — Connect Claude Code

The three exports from steps 3–4 must still be in this shell (`export` is
per-terminal — in a new one, export them again):

```bash
echo "$CLAUDE_CODE_AGENT_ID"; echo "$CLAUDE_CODE_SANDFS_ID"; echo "${CLAUDE_CODE_SANDBOX_API_KEY:0:24}..."
```

Three values printed → go on. (Lost the key? It is shown once at creation;
`cat run/agents.json` has the copy `sandctl` cached — pick the entry by
`agent_id`, old agents accumulate there across reinstalls.) Then:

```bash
cd examples/claude-code
export NODE_EXTRA_CA_CERTS=/etc/sandswap/certs/ca.crt      # TLS deploy: trust the deployer's CA (covers localhost / 127.0.0.1)
claude "Read the local TASK.md, then complete the task using only the sandswap tools for sandbox work."
```

The prompt can also be typed once Claude Code is up — what matters is that
Claude Code is launched from this directory. It reads `.mcp.json` and
`.claude/settings.json` from here. The first launch shows the workspace **trust** dialog — accept
it (project settings, including the MCP auto-approval, are ignored in an
untrusted workspace). `enableAllProjectMcpServers` then approves the
`sandswap` server so there is no MCP prompt. Confirm with `/mcp`: the
`sandswap` server should show **connected** with 12 tools.

## Step 8 — Run the task

If you launched Claude Code with the prompt above it is already running;
otherwise type (or paste `TASK.md`):

```text
Read the local TASK.md, then complete the task using only the sandswap tools for sandbox work.
```

Claude Code will `list_sandfs`, survey the project with **one** `execute`,
read `calc/core.py` with `file_read`, fix it with `file_write`, and re-run
the suite + commit with **one** more `execute` — all through the MCP tools,
with your local shell and editor denied the whole time. `TASK.md` asks for
that shape on purpose: it is the efficient one, and the point of the
example (the analyzer in the next step shows what it saves).

Verify from the outside when it finishes (another terminal; Claude Code
stays open):

```bash
output/sandctl api execute --agent <agent id> --sandfs <sandfs id> \
    --language shell --code 'cd /workspace && python3 -m unittest discover -s tests && git log --oneline'
```

Expected: `OK`, and two commits — `fix calc` on top of `add failing calc
suite`.

## Step 9 — See where the time went

Claude Code records each LLM response and tool result with timestamps. After
running the task, use a normal terminal with the sandbox exports from steps
3–4 (or source `examples/claude-code/.env.sh`):

```bash
python3 examples/claude-code/analyze_session.py             # newest TASK.md session here
python3 examples/claude-code/analyze_session.py <session.jsonl>
```

The analyzer prints the coding loop, the model-response intervals, and tool
execution by layer. It includes the initial prompt wait, groups streamed
blocks by provider message ID, and counts parallel tool waits once. Each
client interval starts at its own recorded `tool_use` and ends at its result.
Tools can run while later model blocks arrive, so the additive task breakdown
counts only tool wait **after model emission**. Table 3 separately sums
individual client intervals, which can overlap model time and double-count
parallel calls.

For `execute`, the gateway reports gateway, sandlot and guest durations. The
analyzer measures 30 `sh -c :` calls on the same sandbox to estimate the guest
process-start floor. Without usable sandbox exports or a reachable gateway,
it prints `NOT MEASURED` with the reason instead of assuming a baseline.
Certificate and hostname verification remain enabled; set `NODE_EXTRA_CA_CERTS`
to the deployment CA and `CLAUDE_CODE_SANDBOX_MCP_URL` to the actual endpoint.

**Timing boundaries.** Client time minus gateway time is a residual containing
client scheduling, serialization, connection handling and transport. It is
not an independently measured network RTT or TLS handshake. File/list tools
have no separate server timing fields, so their client intervals cannot be
attributed wholly to Sandswap. Model API time includes the external provider
path even when Claude Code and Sandswap share a host.

For repeatable comparisons, record client/server placement, virtualization,
transport (HTTP/HTTPS, direct/SSH), connection reuse, model/version, task and
sandbox template. Measure network RTT separately if attributing network cost.
A Mac→SSH→remote-host run is a useful integration check, but its client/tool
ratios are specific to that network path. Do not compare them directly with
a same-host server-latency benchmark.

### Bare metal

On 2026-11-29, the interactive steps 7–8 ran three times on the SandSwap host
using Claude Code 2.1.77 and GLM-5.3-flash, with source `b9a66cf` and the
reviewed printing-only analyzer patch. Tables 1–3 show the first run; all
three results appear below. The normal project settings allowed local `Read`
of `TASK.md`; all sandbox work used MCP. The first run made five successful
MCP calls. In all three runs, the five original tests remained unchanged and
passed, independent function checks passed, and `fix calc` was committed
with a clean worktree.

The host had two Xeon Gold 6248R CPUs (48 cores / 96 threads), Linux
`6.8.0-149-generic`, and no host virtualization. The single-node deployment
used a `medium:3` pool (4 vCPUs / 1 GiB per VM) and flat Ubuntu 24.04 SandFS.
MCP connected to `https://localhost:3000/mcp` with CA/hostname verification;
the model endpoint remained external. A passive loopback capture confirmed
reuse of one TCP connection for the MCP calls within each run. CPU
affinity/cache state were not controlled.

**Table 1 — the loop, in time order.** The local prompt read, then the sandbox coding loop.

```text
Table 1  the loop, in time order   (turn: 28.13 s, 7 LLM calls, 6 tool calls)
--------------------------------------------------------------------
call  LLM call / tool                                            time
--------------------------------------------------------------------
   1  call  (no reasoning text)                                5.64 s
            Read         TASK.md                                    13.0 ms
   2  call  (no reasoning text)                                2.10 s
            list_sandfs                                             12.0 ms
   3  call  (no reasoning text)                                2.70 s
            execute                                                 90.0 ms
                           cd /workspace
                           git log --oneline
                           echo ---
                           ls -R calc tests
                           echo ---
                           python3 -m unittest discover -s tests -v 2>&1 | tail -15
   4  call  (no reasoning text)                                2.24 s
            file_read    core.py                                    52.0 ms
   5  call  Bugs: add uses subtraction; fib loop should ru     5.50 s
            file_write   core.py                                    57.0 ms
   6  call  (no reasoning text)                                3.83 s
            execute                                                113.0 ms
                           cd /workspace
                           python3 -m unittest discover -s tests
                           git add -A
                           git -c user.email=agent@sandswap -c user.name=agent commit
                           -qm "fix calc"
                           git log --oneline
   7  call  Done. The task is complete in three execute ca     5.79 s
--------------------------------------------------------------------
      LLM (all calls)                                         27.79 s
      tools (exclusive wait)                                   0.34 s
      turn total                                              28.13 s
```

**Table 2 — where the LLM's time goes.** This provider did not report thinking
durations; `0.00 s` in that column means unavailable, not zero reasoning.

```text
Table 2  where the LLM's time goes
--------------------------------------------------------------------
call   before first token  emitting blocks   of which thinking  what it decided
--------------------------------------------------------------------
   1               5.64 s           0.00 s              0.00 s  (no reasoning text)
   2               2.10 s           0.00 s              0.00 s  (no reasoning text)
   3               2.70 s           0.00 s              0.00 s  (no reasoning text)
   4               2.24 s           0.00 s              0.00 s  (no reasoning text)
   5               4.36 s           1.14 s              0.00 s  Bugs: add uses subtraction; fib lo
   6               3.83 s           0.00 s              0.00 s  (no reasoning text)
   7               5.79 s           0.00 s              0.00 s  Done. The task is complete in thre
--------------------------------------------------------------------
                  26.65 s           1.14 s              0.00 s

  before first token  (prompt → first block: queueing + thinking)     26.65 s   94.7%
  emitting blocks     (thinking + text + tool_use reach the client)    1.14 s    4.1%
  tools               (Table 3; after the model's last block)           0.34 s    1.2%
  sum                                                                      28.13 s  100.0%
```

**Table 3 — tool execution, by layer.** The guest shell floor was measured
live as the median of 30 calls: **2.5 ms**.

```text
Table 3  tool execution, by layer
--------------------------------------------------------------------
call  tool            client  residual   gateway  dispatch  exec floor   command
--------------------------------------------------------------------
   1  Read            13.0ms  (local tool, not Sandswap)
   2  list_sandfs     12.0ms                               (no command)
   3  execute         90.0ms     5.7ms     0.4ms     0.4ms       2.5ms    81.1ms
   4  file_read       52.0ms                               (no command)
   5  file_write      57.0ms                               (no command)
   6  execute        113.0ms     4.1ms     0.4ms     0.4ms       2.5ms   105.7ms
--------------------------------------------------------------------
  Sandswap calls (5): 0.32 s   of which Sandswap itself 0.01 s (3.2 ms per execute), the commands 0.19 s
  (file/list calls report no server timing; their client time is not booked as Sandswap's)
  non-Sandswap tools (1): 0.01 s
  exec floor = median exec of `sh -c :` on this sandbox (2.5 ms): guest mount bookkeeping + fork/execve + shell start,
  charged to Sandswap; 'command' = exec − floor.
```

The description columns quote the model: its final text says three executes,
but the recorded tool events contain **two**. The tables use the recorded
calls and timings, not the model's own count.

The three consecutive runs reset the same seed and used the same prompt,
model and settings. All passed; the slower third run is included. Values
are rounded independently. Run 3 also read `tests/test_calc.py`, so its six
MCP calls are not the same tool mix as the first two runs' five calls.

| Run | Turn / LLM (s) | Exclusive tool wait (s) | MCP client intervals, summed (s) | `core.py` read (ms) |
|-----|----------------|-------------------------|----------------------------------|--------------------|
| 1 (Tables 1–3) | 28.13 / 27.79 | 0.34 | 0.32 | 52 |
| 2 | 30.87 / 30.59 | 0.29 | 0.28 | 56 |
| 3 | 33.42 / 32.54 | 0.89 | 1.42 | 543 |

**Why a file read can look slow.** Aligning the transcript with passive
loopback TCP timestamps gives the following breakdown for `core.py`.
Request→response includes transport and server work; it is not an isolated
file-I/O timer. Each request reused the established TLS connection.

| Run | `tool_use`→request (ms) | Request→response (ms) | Response→`tool_result` (ms) |
|-----|------------------------|-----------------------|----------------------------|
| 1 | 48.8 | 2.3 | 0.9 |
| 2 | 52.0 | 2.3 | 1.7 |
| 3 | 538.6 | 2.4 | 1.9 |

Most of these client intervals elapsed before the HTTP request was sent.
The **536 ms** is the difference between two `tool_use` row timestamps in
Claude Code's transcript (the `core.py` and `test_calc.py` reads). It is a
client-side model-streaming interval, not a gateway timer or HTTP round trip;
it does not prove that Claude Code waited for an incomplete tool block. The
**543 ms** is the first read's full client interval: 538.6 ms before sending,
2.4 ms request→response, and 1.9 ms until the recorded result. The reused
connection had no new TLS handshake for this request. File reads expose no
separate gateway duration, so 2.4 ms is a captured request→response interval,
not an exact measurement of gateway processing. These observations do not
show a hundreds-of-milliseconds file-read delay inside Sandswap. The earlier
2026-11-28 sample's **187 ms** was a real transcript interval, but had no
packet capture; its precise cause remains unknown.

A separate standard-library HTTPS client repeatedly read the original
317-byte `calc/core.py` through MCP and directly through `/agent/file`.
The table reports median / nearest-rank P95 in ms; each response's bytes
were checked, with zero errors. The burst cases alternated MCP and direct
requests (five warmups per route excluded). New-TLS samples include a fresh
TCP/TLS connection per read; reused samples keep one connection. Idle
samples use `execute(:)` followed by 1.1 s idle before each read.

| Condition | Samples per route | MCP median / P95 (ms) | Direct API median / P95 (ms) |
|-----------|-------------------|-----------------------|------------------------------|
| Reused TLS, consecutive reads | 100 | 0.55 / 0.58 | 0.52 / 0.56 |
| New TLS connection per read | 100 | 2.85 / 2.91 | 2.81 / 2.87 |
| Reused TLS, after execute + idle | 20 | 1.70 / 2.40 | 1.84 / 2.08 |

These controlled reads did not reproduce a 187 ms server-path delay. They
measure HTTP calls without the model or Claude Code scheduling, so they
must not replace the interactive tool intervals. The earlier 0.49 s tool
wait and this round's 0.29–0.89 s include command execution and client waits,
not just Sandswap overhead. Run 3's first execute alone spent 603.6 ms before
sending its request (92.6 ms request→response). Its server-reported
`gateway_duration_ns` was **92.244198 ms**, including guest command work,
measured from entry to `ExecuteDirect` through construction of its result;
it excludes the outer HTTP/MCP handling and response encoding. Table 3's
`gateway` column is only gateway duration minus sandlot duration, not this
whole server-side interval. Overlapping model/tool time is counted once in
exclusive wait. The measured guest shell floor remained
2.5 ms (30 probes per run); estimated server overhead was 3.2–3.4 ms per
execute, excluding commands, file/list calls and client residual. These
measurements explain why faster guest execution need not translate into a
proportional reduction in the complete agent loop.

### Nested virtualization

The reviewer supplied the [complete regenerated output](https://github.com/ChaoyiHuang/sandswap/pull/71#issuecomment-7275454239)
for the upstream interactive Ubuntu-template run recorded on 2026-11-24:
Claude Code **2.1.318**, model **GLM-5.4**, local `Read` of `TASK.md` and six
MCP calls. Both environment sections use the analyzer at `e5bc0ef`. For this
nested output, the reviewer injected the original run's recorded 30-call
median exec floor, **8.7 ms**; it was not remeasured because that sandbox no
longer exists.

**Table 1 — the loop, in time order.** Each model response followed by its tools.

```text
prompt : Complete the task in TASK.md using only the sandswap tools
exec floor on this sandbox (sh -c :, median of 30): 8.7 ms

Table 1  the loop, in time order   (turn: 75.29 s, 6 LLM calls, 7 tool calls)
--------------------------------------------------------------------
call  LLM call / tool                                            time
--------------------------------------------------------------------
   1  think The user wants me to complete the task in TASK    10.70 s
            Read         TASK.md                                    35.0 ms
            list_sandfs                                             15.0 ms
   2  think The sandbox is claude-code with id sandfs-…     5.46 s
            execute                                                250.0 ms
                           cd /workspace
                           git log --oneline
                           echo ---
                           ls -R calc tests
                           echo ---
                           python3 -m unittest discover -s tests -v 2>&1 | tail -15
   3  think 3 failures out of 5 tests. The tail cut off th     8.23 s
            file_read    core.py                                    22.0 ms
            file_read    test_calc.py                               20.0 ms
   4  think Now let me find the bugs: Bug 1: add — return     27.35 s
            file_write   core.py                                    30.0 ms
   5  call  Now re-running the suite and committing in one     6.93 s
            execute                                                321.0 ms
                           cd /workspace
                           python3 -m unittest discover -s tests
                           git add -A
                           git -c user.email=agent@sandswap -c user.name=agent commit
                           -qm "fix calc"
                           git log --oneline
   6  think All 5 tests pass and the commit is in place. L    15.97 s
--------------------------------------------------------------------
      LLM (all calls)                                         74.65 s
      tools (exclusive wait)                                   0.64 s
      turn total                                              75.29 s
```

**Table 2 — where the LLM's time goes.** Waiting, emission and recorded thinking.

```text
Table 2  where the LLM's time goes
--------------------------------------------------------------------
call   before first token  emitting blocks   of which thinking  what it decided
--------------------------------------------------------------------
   1              10.37 s           0.33 s              5.23 s  The user wants me to complete the
   2               4.43 s           1.03 s              0.64 s  The sandbox is claude-code with id
   3               7.03 s           1.21 s              1.91 s  3 failures out of 5 tests. The tai
   4              23.93 s           3.43 s             19.72 s  Now let me find the bugs: Bug 1: a
   5               6.23 s           0.70 s              0.00 s  Now re-running the suite and commi
   6               9.97 s           6.00 s              6.04 s  All 5 tests pass and the commit is
--------------------------------------------------------------------
                  61.96 s          12.69 s             33.53 s

  before first token  (prompt → first block: queueing + thinking)     61.96 s   82.3%
  emitting blocks     (thinking + text + tool_use reach the client)   12.69 s   16.9%
  tools               (Table 3; after the model's last block)           0.64 s    0.8%
  sum                                                                      75.29 s  100.0%
```

**Table 3 — tool execution, by layer.** Client intervals and gateway-reported layers.

```text
Table 3  tool execution, by layer
--------------------------------------------------------------------
call  tool            client  residual   gateway  dispatch  exec floor   command
--------------------------------------------------------------------
   1  Read            35.0ms  (local tool, not Sandswap)
   1  list_sandfs     15.0ms                               (no command)
   2  execute        250.0ms     9.6ms     0.7ms     1.0ms       8.7ms   230.0ms
   3  file_read       22.0ms                               (no command)
   3  file_read       20.0ms                               (no command)
   4  file_write      30.0ms                               (no command)
   5  execute        321.0ms     9.4ms     0.6ms     1.1ms       8.7ms   301.2ms
--------------------------------------------------------------------
  Sandswap calls (6): 0.66 s   of which Sandswap itself 0.02 s (10.4 ms per execute), the commands 0.53 s
  (file/list calls report no server timing; their client time is not booked as Sandswap's)
  non-Sandswap tools (1): 0.04 s
  exec floor = median exec of `sh -c :` on this sandbox (8.7 ms): guest mount bookkeeping + fork/execve + shell start,
  charged to Sandswap; 'command' = exec − floor.
```

Both table sets now use the corrected accounting. The nested server-overhead
estimate covers measured executes only; file/list client intervals are not
booked as server time. The hosts, Claude Code versions and models differ, so
task totals do not isolate the effect of virtualization.

## Step 10 — Clean up

```bash
output/sandctl api sandfs delete "$CLAUDE_CODE_SANDFS_ID"
output/sandctl api agent delete "$CLAUDE_CODE_AGENT_ID"
```

To remove the deployment as well: `sudo bash deploy/baremetal/uninstall.sh`.

## One-command variant

`setup.sh` does steps 3–6 (reusing an existing agent/SandFS, so it is safe
to rerun) and writes `examples/claude-code/.env.sh` with the exports:

```bash
bash examples/claude-code/setup.sh
source examples/claude-code/.env.sh
export NODE_EXTRA_CA_CERTS=/etc/sandswap/certs/ca.crt   # TLS deploy
cd examples/claude-code && claude "Read the local TASK.md, then complete the task using only the sandswap tools for sandbox work."
```

## Variants

- **Mac / remote client**: copy the deployment CA to the client and export
  the sandbox credentials from steps 3–4; set
  `CLAUDE_CODE_SANDBOX_MCP_URL=https://localhost:34443/mcp` and
  `NODE_EXTRA_CA_CERTS=/path/to/ca.crt`. Open
  `ssh -N -L 127.0.0.1:34443:127.0.0.1:3000 -p <SSH_PORT> <USER>@<HOST>`,
  then run `claude` from this example directory in another terminal with
  those exports. All client/tool intervals include SSH/network costs and
  are not comparable to the same-host tables.
- **Stricter**: add `"Read"` to the deny list so even file *reading* happens
  through `file_read` in the sandbox (then paste TASK.md's text rather than
  naming the file).
- **Looser**: keep local file editing and only route commands through the
  sandbox — `"deny": ["Bash"]`.
- **`--no-tls` deployment**: no file edit needed — `setup.sh` detects the
  plaintext listener and writes
  `CLAUDE_CODE_SANDBOX_MCP_URL=http://localhost:3000/mcp` into `.env.sh`
  (source it before launching). If you exported the values by hand instead,
  `export CLAUDE_CODE_SANDBOX_MCP_URL=http://localhost:3000/mcp`; and skip
  `NODE_EXTRA_CA_CERTS`.
- **More packages**: the flat sandbox is a build environment —
  `apt-get install -y build-essential nodejs` through `execute`, then freeze
  and capture it as a reusable template
  ([Templates](../../docs/how-it-works/templates.md)):

  ```bash
  output/sandctl api sandfs freeze "$CLAUDE_CODE_SANDFS_ID" --on
  output/sandctl api sandfs save-template "$CLAUDE_CODE_SANDFS_ID" --name coding --version v1
  output/sandctl api sandfs freeze "$CLAUDE_CODE_SANDFS_ID" --off
  ```
- **Busybox for pure-shell work**: `rootfs:v1` starts a shell several times
  faster than the Ubuntu template (its `/bin/sh` is a small static busybox,
  Ubuntu's is a dynamic dash); use it when the task needs no Python.
  Statically compiled binaries (C/Go) start in about the time of a shell
  start regardless of template — close to the shell, far from an
  interpreter — if you ship one in the template.

## Troubleshooting

| Symptom | Cause / fix |
|---------|-------------|
| `/mcp` shows `sandswap` **failed** | `CLAUDE_CODE_SANDBOX_API_KEY` not exported in the shell that launched `claude`; or, on a TLS deploy, `NODE_EXTRA_CA_CERTS` unset (Node refuses the deployer's CA); or the URL scheme does not match the deployment (see Variants). |
| Claude asks to approve the MCP server | launched from a directory other than `examples/claude-code` (settings not loaded) — `cd` there first. |
| `Ignoring permissions… this workspace has not been trusted` | accept the trust dialog on the first interactive launch; project settings (including the MCP auto-approval) are ignored in an untrusted workspace. |
| `execute` returns `404 sandfs not found` | wrong `sandfs_id` — the tool schema's `sandfs_id` enum lists the agent's SandFS instances; `list_sandfs` is the source of truth. |
| `sandctl api execute` prints `HTTP 503`, or Claude's `execute` returns `SANDBOX_CLEANING` / `NO_AVAILABLE_SANDBOX` with `retryable: true` | the sandbox is mid-recycle (its previous unmount is still finishing, or the pool is handing over a VM) — a transient of a few ms, not a failure. Run the command again; Claude Code retries on `retryable: true` per the tool contract (the scripts' `sx_exec` already does). |
| After a host reboot the pool shows 0 nodes / sandlot will not start | vsockguard is a BPF program and does not survive a reboot; the sandlot's attest step refuses to start (fail-closed). Re-run step 1 (the deployer re-attaches it), or by hand: `sudo bash security/vsockguard-attach.sh && sudo systemctl reset-failed sandswap-sandlot && sudo systemctl restart sandswap-sandlot`. |
| `HTTP 401 invalid api key` from `sandctl --agent …`, yet the key is right | a `SANDSWAP_API_KEY` left in the shell by something else — sandctl prefers that env var over `--agent` for every call. `unset SANDSWAP_API_KEY` (this example never sets it; it uses `CLAUDE_CODE_SANDBOX_API_KEY`). |
| the key is gone | it is shown once at creation; `cat run/agents.json` has the copy `sandctl` cached (pick the entry by `agent_id` — old agents accumulate there across reinstalls). Otherwise delete the agent and create a new one. |
| `ubuntu:24.04` missing from `template list` | deployed with `--skip-build` before `output/rootfs-ubuntu` existed — `sudo bash build/build.sh ubuntu-rootfs` and redeploy, or register by hand ([Building Templates](../../docs/building/templates.md)). |
| `git: ... dubious ownership` or commit refused | the sandbox runs as root and owns `/workspace`; the task passes `-c user.email/-c user.name` on commit. Add a global identity with `execute` if you prefer. |
| `analyze_session.py` prints `exec floor: NOT MEASURED (…)` | the three exports are missing from this shell (`export` is per-terminal — export them again, or `source examples/claude-code/.env.sh` when `setup.sh` wrote it for this run) or no longer valid — the parentheses say which: `HTTP 401` once the run's agent was deleted, `HTTP 404` its sandbox. The tables are still printed; only Table 3's floor/command split is lost, the whole exec layer landing under `command`. |

## License

Apache-2.0 (see [`../LICENSE`](../LICENSE)) — permissive, so the wiring can
be copied into any project. Everything under `examples/` is Apache-2.0; the
Sandswap components themselves are BUSL-1.1.
