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
 │ .mcp.json → localhost:3000/mcp ─────►│ gateway ──► sandlot ──► tinyVM  │
 │ .claude/settings.json    │  HTTPS    │              SandFS  ◄─ ubuntu  │
 │  Bash/Write/Edit: denied │           │             /workspace (persist)│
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

**Uninstall:**

```bash
sudo bash deploy/baremetal/uninstall.sh/
```

Expected last line: `✓ Environment is clean`. This stops and removes every
unit, detaches vsockguard, and deletes `/etc/sandswap`, `/var/lib/sandswap`
(**all agent and sandbox data**) and the logs.

**Deploy:**

```bash
sudo bash deploy/baremetal/deploy-single-node.sh --skip-build
```

Success is the last line `Sandswap single-node deployment complete!`. Drop
`--skip-build` to build first. `--no-tls` makes the HTTP listeners plaintext
(see [Variants](#variants)).

If preflight reports `[BLOCK]`:

| Blocker | Fix |
|---|---|
| `only NNNMB free on /var/lib filesystem` | clear disk as above |
| `orphan sandswap processes survived cleanup` | uninstall again, then retry |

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
of what a tool call costs here (Step 9).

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

The analyzer rebuilds the turn from the transcript and splits it into LLM
wait and tool wait; Table 3 splits the tool wait per call.

### Bare metal

Steps 7–8 ran three times on 2026-12-03, headless (`claude -p`): Claude
Code 2.1.335, GLM-5.4, single-node `medium:3` pool from the `v0.1.2-rc1`
release package, flat Ubuntu 24.04 SandFS, MCP over
`https://localhost:3000/mcp` with CA verification. All three runs
completed the task (suite green, `fix calc` committed); Tables 1–3 show
the first run.

**Table 1 — the loop, in time order.** The local prompt read, then the sandbox coding loop.

```text
prompt : Read the local TASK.md, then complete the task using only the sandswap
exec floor on this sandbox (sh -c :, median of 30): 2.6 ms

Table 1  the loop, in time order   (turn: 54.61 s, 7 LLM calls, 7 tool calls)
--------------------------------------------------------------------
call  LLM call / tool                                            time
--------------------------------------------------------------------
   1  think Let me start by reading the local TASK.md file     3.57 s
            Read         TASK.md                                    29.0 ms
   2  think Let me follow the task. First, list sandfs and     2.19 s
            list_sandfs                                             12.0 ms
   3  call  (no reasoning text)                                2.55 s
            execute                                                 95.0 ms
                           cd /workspace
                           git log --oneline
                           echo ---
                           ls -R calc tests
                           echo ---
                           python3 -m unittest discover -s tests -v 2>&1 | tail -15
   4  think Only the tail of the output is shown. Let me r     2.03 s
            file_read    core.py                                     9.0 ms
            file_read    test_calc.py                                7.0 ms
   5  think Two bugs: 1. add returns a - b instead of a +     23.08 s
            file_write   core.py                                    10.0 ms
   6  call  (no reasoning text)                                3.04 s
            execute                                                143.0 ms
                           cd /workspace
                           echo "--- status before:"
                           git status --short
                           echo "--- suite:"
                           python3 -m unittest discover -s tests
                           git add -A
                           git -c user.email=agent@sandswap -c user.name=agent commit
                           -qm "fix calc"
                           git log --oneline
                           echo "--- committed:"
                           git show --stat --oneline HEAD
   7  think The suite passes and the commit was made. Howe    17.85 s
--------------------------------------------------------------------
      LLM (all calls)                                         54.31 s
      tools (exclusive wait)                                   0.30 s
      turn total                                              54.61 s
```

**Table 2 — where the LLM's time goes.** Waiting, emission and recorded thinking.

```text
Table 2  where the LLM's time goes
--------------------------------------------------------------------
call   before first token  emitting blocks   of which thinking  what it decided
--------------------------------------------------------------------
   1               3.18 s           0.39 s              0.27 s  Let me start by reading the local
   2               2.19 s           0.00 s              0.40 s  Let me follow the task. First, lis
   3               2.55 s           0.00 s              0.00 s  (no reasoning text)
   4               1.63 s           0.41 s              0.57 s  Only the tail of the output is sho
   5              21.19 s           1.88 s             18.01 s  Two bugs: 1. add returns a - b ins
   6               3.04 s           0.00 s              0.00 s  (no reasoning text)
   7              13.31 s           4.54 s             10.45 s  The suite passes and the commit wa
--------------------------------------------------------------------
                  47.09 s           7.22 s             29.71 s

  before first token  (prompt → first block: queueing + thinking)     47.09 s   86.2%
  emitting blocks     (thinking + text + tool_use reach the client)    7.22 s   13.2%
  tools               (Table 3; after the model's last block)           0.30 s    0.5%
  sum                                                                      54.61 s  100.0%
```

**Table 3 — tool execution, by layer.**

```text
Table 3  tool execution, by layer
------------------------------------------------------------------------------------------
Total = Claude Code ↔ Sandswap + ② Sandswap overhead + ③ command execution.

sandbox call                         total         Claude Code ↔   ② Sandswap    ③ command
                                                        Sandswap     overhead    execution
------------------------------------------------------------------------------------------
1. list_sandfs                     12.0 ms   (not split) 12.0 ms            —            —
2. execute: shell, git, python     95.0 ms                7.4 ms       3.2 ms      84.3 ms
3. file_read core.py                9.0 ms                6.9 ms       0.8 ms       1.3 ms
4. file_read test_calc.py           7.0 ms                5.5 ms       0.3 ms       1.1 ms
5. file_write core.py              10.0 ms                8.0 ms       0.7 ms       1.3 ms
6. execute: shell, git, python    143.0 ms               10.4 ms       3.2 ms     129.5 ms
------------------------------------------------------------------------------------------
total                             276.0 ms              ~38.2 ms       8.2 ms     217.5 ms

  `execute`'s ② includes the exec floor (2.6 ms `sh -c :` median of 30, mount + fork/execve +
  shell start); file tools spawn no process — their warden I/O is ③, exec floor 0
  The Claude Code ↔ Sandswap hop pays a fresh MCP connection per call (TCP + TLS handshake +
  initialize); on a kept-alive connection it is ~0.5 ms (see docs/benchmark).
```

### Nested virtualization

The same task on a nested-virtualization host (2026-12-03, Claude Code
2.1.318, GLM-5.4).

**Table 1 — the loop, in time order.** Each model response followed by its tools.

```text
prompt : Read the local TASK.md, then complete the task using only the sandswap
exec floor on this sandbox (sh -c :, median of 30): 8.7 ms

Table 1  the loop, in time order   (turn: 76.47 s, 7 LLM calls, 7 tool calls)
--------------------------------------------------------------------
call  LLM call / tool                                            time
--------------------------------------------------------------------
   1  call  I'll start by reading the local TASK.md file.      2.10 s
            Read         TASK.md                                    37.0 ms
   2  think The task is clear. Let me start by calling lis     4.20 s
            list_sandfs                                             16.0 ms
   3  think There's one sandbox named claude-code with id      2.37 s
            execute                                                240.0 ms
                           cd /workspace
                           git log --oneline
                           echo ---
                           ls -R calc tests
                           echo ---
                           python3 -m unittest discover -s tests -v 2>&1 | tail -15
   4  think The survey shows: - One commit: 985190b add fa     4.79 s
            file_read    core.py                                    15.0 ms
            file_read    test_calc.py                               14.0 ms
   5  think Now I can see both files. Let me analyze the b    22.28 s
            file_write   core.py                                    15.0 ms
   6  think File written, size 317 (same as original — two     9.59 s
            execute                                                359.0 ms
                           cd /workspace
                           python3 -m unittest discover -s tests
                           git add -A
                           git -c user.email=agent@sandswap -c user.name=agent commit
                           -qm "fix calc"
                           git log --oneline
                           echo ---
                           git show --stat --format=oneline HEAD
   7  think The task is complete. Let me analyze the resul    30.46 s
--------------------------------------------------------------------
      LLM (all calls)                                         75.79 s
      tools (exclusive wait)                                   0.68 s
      turn total                                              76.47 s
```

**Table 2 — where the LLM's time goes.** Waiting, emission and recorded thinking.

```text
Table 2  where the LLM's time goes
--------------------------------------------------------------------
call   before first token  emitting blocks   of which thinking  what it decided
--------------------------------------------------------------------
   1               1.94 s           0.16 s              0.00 s  I'll start by reading the local TA
   2               3.70 s           0.49 s              1.21 s  The task is clear. Let me start by
   3               1.73 s           0.64 s              0.54 s  There's one sandbox named claude-c
   4               3.40 s           1.39 s              2.07 s  The survey shows: - One commit: 98
   5              19.14 s           3.14 s             17.52 s  Now I can see both files. Let me a
   6               8.17 s           1.43 s              0.92 s  File written, size 317 (same as or
   7              26.17 s           4.29 s             23.91 s  The task is complete. Let me analy
--------------------------------------------------------------------
                  64.25 s          11.54 s             46.16 s

  before first token  (prompt → first block: queueing + thinking)     64.25 s   84.0%
  emitting blocks     (thinking + text + tool_use reach the client)   11.54 s   15.1%
  tools               (Table 3; after the model's last block)           0.68 s    0.9%
  sum                                                                      76.47 s  100.0%
```

**Table 3 — tool execution, by layer.** Same column meanings as above.

```text
Table 3  tool execution, by layer
------------------------------------------------------------------------------------------
Total = Claude Code ↔ Sandswap + ② Sandswap overhead + ③ command execution.

sandbox call                         total         Claude Code ↔   ② Sandswap    ③ command
                                                        Sandswap     overhead    execution
------------------------------------------------------------------------------------------
1. list_sandfs                     16.0 ms   (not split) 16.0 ms            —            —
2. execute: shell, git, python    240.0 ms                9.1 ms      10.4 ms     220.6 ms
3. file_read core.py               15.0 ms                7.9 ms       2.1 ms       5.1 ms
4. file_read test_calc.py          14.0 ms                6.2 ms       1.7 ms       6.1 ms
5. file_write core.py              15.0 ms                8.1 ms       2.0 ms       4.9 ms
6. execute: shell, python, git    359.0 ms                8.8 ms      10.3 ms     339.9 ms
------------------------------------------------------------------------------------------
total                             659.0 ms              ~40.1 ms      26.5 ms     576.6 ms

  `execute`'s ② includes the exec floor (8.7 ms `sh -c :` median of 30, mount + fork/execve +
  shell start); file tools spawn no process — their warden I/O is ③, exec floor 0
  The Claude Code ↔ Sandswap hop pays a fresh MCP connection per call (TCP + TLS handshake +
  initialize); on a kept-alive connection it is ~0.5 ms (see docs/benchmark).
```

The hosts and Claude Code versions differ between the two table sets — the
model is GLM-5.4 in both, the bare-metal runs headless — so task totals do
not isolate the effect of virtualization; what carries over is the split:
the LLM owns ~99% of the turn in both.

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
