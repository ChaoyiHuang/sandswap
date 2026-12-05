#!/usr/bin/env python3
# Copyright 2026 Chaoyi Huang. All rights reserved.
#
# SPDX-License-Identifier: Apache-2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""analyze_session.py — where did the Claude Code run's time go?

Reads the session transcript Claude Code wrote for THIS directory (the newest
one under ~/.claude/projects/, or a path you give) and reconstructs the turn as
the loop it really is:

    user prompt → [thinking → tool call → tool result] × N → final answer

For every round it prints the LLM's thinking time, the tool it called, and how
long that tool took, then totals: LLM vs. tools vs. Sandswap. The point the
numbers make: the sandbox is a rounding error — the loop count is the cost.

Usage:
  python3 analyze_session.py                 # newest session for this directory
  python3 analyze_session.py <session.jsonl> # a specific transcript
"""
import glob
import json
import os
import re
import ssl
import sys
import textwrap
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))


TASK_MARKER = "TASK.md"   # the task prompt names this file; only such sessions count


def transcript_head(path: str):
    """(first user-typed text, recorded cwd) of a transcript — ('', '') when
    it has neither. Reads only as far as the rows that carry them: the first
    user row has both."""
    text = cwd = ""
    try:
        for line in Path(path).read_text().splitlines():
            if not line.strip():
                continue
            r = json.loads(line)
            cwd = cwd or r.get("cwd") or ""
            if not text and r.get("type") == "user":
                c = r.get("message", {}).get("content")
                if isinstance(c, str) and c.strip():
                    text = c
                elif isinstance(c, list):
                    for b in c:
                        if isinstance(b, dict) and b.get("type") == "text" and b.get("text", "").strip():
                            text = b["text"]
                            break
            if text and cwd:
                break
    except (OSError, json.JSONDecodeError):
        pass
    return text, cwd


def first_user_text(path: str) -> str:
    """The first user-typed text of a transcript, or '' if there is none."""
    return transcript_head(path)[0]


def project_key(cwd: str) -> str:
    """The name Claude Code gives the directory it files `cwd`'s transcripts
    in: EVERY character that is not a letter or a digit becomes '-' — '/'
    and '.', but also '_', '+', '~', '@', a space…, so /home/alice_smith/x
    lands in '-home-alice-smith-x'. A name over 200 characters is cut and
    given a hash suffix, which this does not reproduce (sessions_for then
    falls back to the transcripts' own `cwd`)."""
    return re.sub(r"[^a-zA-Z0-9]", "-", cwd)


def sessions_for(cwd: str):
    """(transcripts recorded for `cwd`, newest first; where they were looked
    for): the directory project_key(cwd) names — or, when that does not
    exist, every transcript whose own `cwd` row names this directory."""
    config = os.environ.get("CLAUDE_CONFIG_DIR", os.path.expanduser("~/.claude"))
    root = os.path.join(config, "projects")
    proj = os.path.join(root, project_key(cwd))
    if os.path.isdir(proj):
        found = [os.path.join(proj, f) for f in os.listdir(proj) if f.endswith(".jsonl")]
        return sorted(found, key=os.path.getmtime, reverse=True), f"looked in {proj}"
    want, found = os.path.realpath(cwd), []
    for p in glob.glob(os.path.join(root, "*", "*.jsonl")):
        rec = transcript_head(p)[1]
        if rec and os.path.realpath(rec) == want:
            found.append(p)
    return (sorted(found, key=os.path.getmtime, reverse=True),
            f"looked for a transcript under {root} recorded in it")


def newest_task_session(cwd: str) -> str:
    """The newest transcript for `cwd` that is a run of THIS example's task.

    Any session in the directory would match by mtime alone — including one
    where the user only ran `cd ..` — so require the first user prompt to be
    the TASK.md task, newest first.
    """
    sessions, where = sessions_for(cwd)
    if not sessions:
        sys.exit(f"no Claude Code sessions recorded for {cwd} ({where})")
    for path in sessions:
        if TASK_MARKER in first_user_text(path):
            return path
    sys.exit(f"none of the {len(sessions)} session(s) recorded for {cwd} is a run of the "
             f"{TASK_MARKER} task (first prompt must mention it) — run the task first, "
             f"or pass a .jsonl path")


EXEC_FLOOR_MS = None   # measured once per run: median exec of `sh -c :` on the demo sandbox
EXEC_FLOOR_WHY = ""    # why it could not be measured, when it could not (shown in the header)


def measure_exec_floor() -> float:
    """The sandbox's fixed per-exec cost on THIS deployment: the median
    exec_duration_ns of `sh -c :` over 30 calls on the same SandFS. Everything a command
    pays before its own work — guest mount bookkeeping, fork+execve, shell
    start — and therefore Sandswap's, not the command's. Returns 0.0 when it
    cannot be measured — the reason goes into EXEC_FLOOR_WHY — in which case
    the whole exec layer is reported as the command's, as before.
    """
    global EXEC_FLOOR_WHY
    import http.client, statistics, time
    EXEC_FLOOR_WHY = ""
    agent = os.environ.get("CLAUDE_CODE_AGENT_ID", "")
    sandfs = os.environ.get("CLAUDE_CODE_SANDFS_ID", "")
    key = os.environ.get("CLAUDE_CODE_SANDBOX_API_KEY", "")
    if not (agent and sandfs and key):
        EXEC_FLOOR_WHY = ("CLAUDE_CODE_AGENT_ID, CLAUDE_CODE_SANDFS_ID and CLAUDE_CODE_SANDBOX_API_KEY "
                          "are not all exported in this shell; export the three to measure it")
        return 0.0
    try:
        url = urlsplit(os.environ.get("CLAUDE_CODE_SANDBOX_MCP_URL", "https://localhost:3000/mcp"))
        if url.scheme not in ("http", "https") or not url.hostname or url.username or url.password:
            raise ValueError("expected HTTP(S) without embedded credentials")
        port = url.port  # validate before connecting
    except ValueError:
        EXEC_FLOOR_WHY = "CLAUDE_CODE_SANDBOX_MCP_URL must be HTTP(S) with a valid port and no embedded credentials"
        return 0.0
    hdr = {"Authorization": f"Bearer {key}", "X-Sandswap-Api-Key": key,
           "Content-Type": "application/json"}
    c = None
    try:
        if url.scheme == "https":
            ca = os.environ.get("NODE_EXTRA_CA_CERTS")
            if not ca and os.path.isfile("/etc/sandswap/certs/ca.crt"):
                ca = "/etc/sandswap/certs/ca.crt"
            ctx = ssl.create_default_context(cafile=ca)
            c = http.client.HTTPSConnection(url.hostname, port, context=ctx, timeout=10)
        else:
            c = http.client.HTTPConnection(url.hostname, port, timeout=10)
        c.connect()
    except OSError as e:
        if c is not None:
            c.close()
        EXEC_FLOOR_WHY = f"cannot reach the gateway on {url.hostname}:{port or (443 if url.scheme == 'https' else 80)} ({e})"
        return 0.0
    xs = []
    status, d = None, {}
    for _ in range(30):
        try:
            path = url.path.removesuffix("/mcp").rstrip("/") + "/agent/execute"
            c.request("POST", path, headers=hdr,
                      body=json.dumps({"sandfs_id": sandfs, "language": "shell", "code": ":"}))
            resp = c.getresponse()
            raw = resp.read()
        except (OSError, http.client.HTTPException) as e:
            EXEC_FLOOR_WHY = f"the gateway connection failed ({e})"
            break
        status = resp.status
        try:
            d = json.loads(raw)
        except ValueError:            # not JSON (a bare 503 carries no body)
            d = {}
        if not isinstance(d, dict):
            d = {}
        if status == 200 and "exec_duration_ns" in d:
            xs.append(d["exec_duration_ns"] / 1e6)
        elif d.get("retryable"):      # mid-recycle: a transient, probe again
            time.sleep(d.get("retry_after_ms", 2000) / 1000)
        else:                         # a refusal — a deleted agent's key is a 401
            break
    c.close()
    if xs:
        return statistics.median(xs)
    if not EXEC_FLOOR_WHY:
        gone = " — exported ids or key that are no longer valid" if status in (401, 404) else ""
        EXEC_FLOOR_WHY = ("the sandbox answered busy on all 30 probes" if d.get("retryable") else
                          f"the gateway answered HTTP {status} {d.get('error', '')} for agent {agent} "
                          f"/ sandfs {sandfs}{gone}")
    return 0.0


def plain(text: str) -> str:
    """Markdown-free single line for a fixed-width column."""
    for ch in ("**", "`", "__"):
        text = text.replace(ch, "")
    return " ".join(text.split())


def ts(r):
    return datetime.fromisoformat(r["timestamp"].replace("Z", "+00:00"))


def interval_union_seconds(intervals):
    """Elapsed time covered by intervals, counting overlaps only once."""
    end = None
    total = 0.0
    for start, stop in sorted(intervals):
        if stop <= start:
            continue
        total += max(0.0, (stop - max(start, end or start)).total_seconds())
        end = max(stop, end or stop)
    return total


def main():
    if len(sys.argv) > 1:
        path = sys.argv[1]
    else:
        path = newest_task_session(HERE)
    rows = [json.loads(l) for l in Path(path).read_text().splitlines() if l.strip()]
    conv = [r for r in rows if r.get("type") in ("user", "assistant") and "timestamp" in r]
    if not conv:
        sys.exit("transcript has no conversational rows")
    first = first_user_text(path)
    if TASK_MARKER not in first:
        sys.exit(f"{path} is not a run of the {TASK_MARKER} task (first user prompt: {first[:60]!r}) "
                 f"— the analysis only makes sense for this example's task")

    # Group assistant blocks by requestRef or provider message id: one LLM round-trip = one thinking
    # block (optional) + text blocks + tool_use blocks. The transcript carries
    # one row per block, so the group is the unit that answers "how many times
    # did the model think, and what did each round do?".
    turns = []           # each: {think_ms, t_start, t_end, text, tools:[{name, arg, id}]}
    by_ref = {}
    tool_owner = {}      # tool_use id → (turn index, tool index)
    prompt_at = None
    prompt_text = ""
    for r in conv:
        content = r["message"].get("content")
        blocks = content if isinstance(content, list) else [{"type": "text", "text": content}]
        if r["type"] == "assistant":
            ref = r.get("requestRef") or r["message"].get("id") or r["uuid"]
            t = by_ref.get(ref)
            if t is None:
                t = {"think_ms": 0, "t_start": ts(r), "t_end": ts(r), "text": "", "tools": [],
                     "results": {}, "raw_thinking": []}
                by_ref[ref] = t
                turns.append(t)
            t["t_end"] = max(t["t_end"], ts(r))
            for b in blocks:
                bt = b.get("type")
                if bt == "thinking":
                    t["think_ms"] += r.get("thinkingDurationMs") or 0
                    t["raw_thinking"].append((b.get("thinking") or "").replace("\n", " "))
                elif bt == "text" and b.get("text", "").strip():
                    t["text"] = (t["text"] + " " + b["text"]).strip()
                elif bt == "tool_use":
                    arg = b.get("input", {})
                        # local tools use command/file_path; the Sandswap MCP tools
                    # put the shell script in `code` and the target in `path`
                    arg = (arg.get("command") or arg.get("code") or arg.get("file_path")
                           or arg.get("path") or "")
                    t["tools"].append({"name": b["name"], "arg": str(arg), "id": b["id"], "t_use": ts(r),
                                       "ms": None, "out": "", "err": False})
                    tool_owner[b["id"]] = (turns.index(t), len(t["tools"]) - 1)
        else:
            for b in blocks:
                if b.get("type") == "tool_result":
                    out = b.get("content")
                    if isinstance(out, list):
                        out = " ".join(x.get("text", "") for x in out if isinstance(x, dict))
                    own = tool_owner.get(b.get("tool_use_id"))
                    if own is None:
                        continue
                    if own:
                        ti, pi = own
                        tool = turns[ti]["tools"][pi]
                        tool["t_result"] = ts(r)
                        tool["ms"] = (ts(r) - tool["t_use"]).total_seconds() * 1000
                        # keep enough of a Sandswap execute result to read its timing fields
                        keep = 400 if "exec_duration_ns" in (out or "") else 70
                        tool["out"] = (out or "")[:keep].replace("\n", " ")
                        tool["err"] = bool(b.get("is_error"))
                    # the gateway reports its own stage timings in every execute
                    # result; keep them so a tool row can show every dimension
                    gw = {}
                    for k in ("exec_duration_ns", "sandlot_duration_ns", "gateway_duration_ns"):
                        m = re.search(r'"%s":\s*(\d+)' % k, out or "")
                        if m:
                            gw[k] = int(m.group(1)) / 1e6
                    tool["gw"] = gw
                    turns[ti]["t_last_result"] = max(ts(r), turns[ti].get("t_last_result", ts(r)))
                elif b.get("type") == "text" and b.get("text", "").strip() and prompt_at is None:
                    prompt_at = ts(r)
                    prompt_text = b["text"][:70].replace("\n", " ")

    # Trim to the task turn: stop before any later user prompt (what the user
    # typed next), which would start a new turn.
    later_prompt = None
    seen_first = False
    for r in conv:
        if r["type"] == "user" and isinstance(r["message"].get("content"), str) or (
                r["type"] == "user" and isinstance(r["message"].get("content"), list)
                and any(b.get("type") == "text" for b in r["message"]["content"])):
            if seen_first:
                later_prompt = ts(r)
                break
            seen_first = True
    if later_prompt:
        turns = [t for t in turns if t["t_start"] < later_prompt]

    global EXEC_FLOOR_MS
    EXEC_FLOOR_MS = measure_exec_floor()

    # ── collect everything first, then print three tables ──────────────────
    #   Table 1  the loop, in time order: each LLM call, then the tools it called
    #   Table 2  the LLM's time, split into its phases
    #   Table 3  tool execution, split into measured layers
    think_total = sum(t["think_ms"] for t in turns)
    if not turns:
        sys.exit("transcript has no assistant turns for this task")
    first_t0 = prompt_at or turns[0]["t_start"]
    last = turns[-1]
    last_end = max(last["t_end"], last.get("t_last_result", last["t_end"]))
    span = (last_end - first_t0).total_seconds()
    wait_total = emit_total = 0.0
    llm_rows = []                  # (call, wait_s, emit_s, think_ms, tools)
    tool_rows = []                 # dicts: call, name, arg, ms, gw{}, err
    prev_end = prompt_at
    for i, t in enumerate(turns, 1):
        wait = (t["t_start"] - prev_end).total_seconds() if prev_end else None
        emit = (t["t_end"] - t["t_start"]).total_seconds()
        if wait is not None:
            wait_total += max(wait, 0.0)
        emit_total += emit
        llm_rows.append((i, wait, emit, t["think_ms"], len(t["tools"]),
                         plain(next((x for x in t.get("raw_thinking", []) if x.strip()), "")
                               or t["text"] or "(no reasoning text)")))
        for tool in t["tools"]:
            tool_rows.append({"call": i, "name": tool["name"].replace("mcp__sandswap__", ""),
                              "sandswap": tool["name"].startswith("mcp__sandswap__"),
                              "arg": plain(tool["arg"]), "ms": tool["ms"] or 0.0,
                              "gw": tool.get("gw") or {}, "err": tool["err"]})
        prev_end = max(t["t_end"], t.get("t_last_result", t["t_end"]))
    # Tools can run while later blocks of the same model response arrive.
    # Count only the post-emission wait in the additive task decomposition,
    # so that LLM + tools = turn total exactly.
    tool_wall = sum(max(0.0, (t.get("t_last_result", t["t_end"]) - t["t_end"]).total_seconds())
                    for t in turns)
    n_tools = len(tool_rows)
    n_sw = sum(1 for r in tool_rows if r["sandswap"])
    floor = EXEC_FLOOR_MS or 0.0
    non_sw_total = sum(r["ms"] for r in tool_rows if not r["sandswap"])

    W = 68
    def rule(): print("-" * W)
    def head(title):
        print(); print(title); rule()

    print(f"session: {os.path.basename(path)}")
    print(f"prompt : {plain(prompt_text) if prompt_at else '?'}")
    if EXEC_FLOOR_MS:
        print(f"exec floor on this sandbox (sh -c :, median of 30): {EXEC_FLOOR_MS:.1f} ms")
    else:
        print(textwrap.fill(f"exec floor: NOT MEASURED ({EXEC_FLOOR_WHY}) — the whole exec layer is "
                            "reported as the command's, which UNDERSTATES Sandswap's own share by ~the "
                            "floor per execute.",
                            width=96, subsequent_indent=" " * 12,
                            break_long_words=False, break_on_hyphens=False))

    # ── Table 1: the loop ─────────────────────────────────────────────────
    head(f"Table 1  the loop, in time order   (turn: {span:.2f} s, {len(turns)} LLM calls, {n_tools} tool calls)")
    print(f"{'call':>4}  {'LLM call / tool':<52} {'time':>10}")
    rule()
    for (i, wait, emit, think_ms, ntool, desc), t in zip(llm_rows, turns):
        label = "think" if think_ms else "call "
        print(f"{i:>4}  {label} {desc[:46]:<46} {(emit + (wait or 0)):>8.2f} s")
        for r in [x for x in tool_rows if x["call"] == i]:
            # the time column is a fixed-width, right-aligned field on every row
            # so the eye can scan it; the name column is fixed too.
            name, timecol = f"{r['name']:<12}", f"{r['ms']:>8.1f} ms"
            if r["name"] == "execute":
                print(f"{'':>4}  {'':<5} {name} {'':<38} {timecol}")
                # the command, one line per `&&`-separated step: its own structure
                for step in [x.strip() for x in r["arg"].replace("\\n", " ").split("&&")]:
                    while len(step) > 60:                  # wrap a long step on spaces
                        cut = step.rfind(" ", 0, 60)
                        cut = cut if cut > 0 else 60
                        print(f"{'':>4}  {'':<5} {'':<12}   {step[:cut]}")
                        step = step[cut:].strip()
                    print(f"{'':>4}  {'':<5} {'':<12}   {step}")
            else:
                # show the file name only — the path is the example's own checkout
                arg = ("ERR " if r["err"] else "") + os.path.basename(r["arg"].rstrip("/"))
                print(f"{'':>4}  {'':<5} {name} {arg[:38]:<38} {timecol}")
    rule()
    print(f"{'':>4}  {'LLM (all calls)':<52} {wait_total + emit_total:>8.2f} s")
    print(f"{'':>4}  {'tools (exclusive wait)':<52} {tool_wall:>8.2f} s")
    print(f"{'':>4}  {'turn total':<52} {span:>8.2f} s")

    # ── Table 2: the LLM's time ───────────────────────────────────────────
    head("Table 2  where the LLM's time goes")
    print(f"{'call':>4}  {'before first token':>19} {'emitting blocks':>16} {'of which thinking':>19}  what it decided")
    rule()
    for i, wait, emit, think_ms, ntool, desc in llm_rows:
        w = f"{wait:>17.2f} s" if wait is not None else f"{'(first)':>17}"
        print(f"{i:>4}  {w} {emit:>14.2f} s {think_ms/1000:>17.2f} s  {desc[:34]}")
    rule()
    print(f"{'':>4}  {wait_total:>17.2f} s {emit_total:>14.2f} s {think_total/1000:>17.2f} s")
    print()
    print(f"  before first token  (prompt → first block: queueing + thinking)   {wait_total:>7.2f} s  {wait_total/span*100:5.1f}%")
    print(f"  emitting blocks     (thinking + text + tool_use reach the client) {emit_total:>7.2f} s  {emit_total/span*100:5.1f}%")
    print(f"  tools               (Table 3; after the model's last block)        {tool_wall:>7.2f} s  {tool_wall/span*100:5.1f}%")
    print(f"  {'sum':<70} {span:>7.2f} s  100.0%")

    # ── Table 3: tool execution ───────────────────────────────────────────
    # Fixed-width table, the same shape the example's README shows: Total =
    # Claude Code ↔ Sandswap (client-side residual) + ② Sandswap's own
    # overhead + ③ the command itself. Local (non-Sandswap) tools are not
    # table rows. The numbers are the same layers as before, only the
    # columns are regrouped, at the same display precision: ② is the
    # gateway + dispatch + exec floor triple, ③ is what remains of the exec
    # layer (all of it when the floor is unmeasured).
    L, R = 32, 90                   # label column / table width
    print()
    print("Table 3  tool execution, by layer")
    print("-" * R)
    print("Total = Claude Code ↔ Sandswap + ② Sandswap overhead + ③ command execution.")
    print()
    print(f"{'sandbox call':<{L}} {'total':>9} {'Claude Code ↔':>21} {'② Sandswap':>12} {'③ command':>12}")
    print(f"{'':<{L}} {'':>9} {'Sandswap':>21} {'overhead':>12} {'execution':>12}")
    print("-" * R)
    total_ms = residual_total = own_total = command_total = 0.0
    n_measured = 0
    for j, r in enumerate([x for x in tool_rows if x["sandswap"]], 1):
        if r["name"] == "execute":
            # what the command itself uses, in order of first appearance;
            # everything already runs through a shell, so that one leads
            cmd = r["arg"].replace("\\n", " ")   # the stored code keeps literal \n's
            seen = []
            for tok in re.findall(r"\b(?:python3?|pip3?|git|go|cargo|npm|npx|node|make|curl|apt-get|apt|jq)\b", cmd):
                tool = {"python": "python", "python3": "python", "pip": "pip", "pip3": "pip",
                        "apt": "apt", "apt-get": "apt"}.get(tok, tok)
                if tool not in seen:
                    seen.append(tool)
            if len(seen) > 3:                 # keep the label short in the table
                seen = seen[:3] + ["…"]
            label = f"{j}. execute: shell{', ' + ', '.join(seen) if seen else ''}"
        else:
            base = os.path.basename(r["arg"].rstrip("/")) if r["name"].startswith("file_") and r["arg"] else ""
            label = f"{j}. {r['name']} {base}" if base else f"{j}. {r['name']}"
        ms_d = round(r["ms"], 1)
        tot_s = f"{ms_d:.1f} ms"
        total_ms += ms_d
        if "gateway_duration_ns" in r["gw"]:
            g = r["gw"]
            ex, sl = g.get("exec_duration_ns", 0.0), g.get("sandlot_duration_ns", 0.0)
            n_measured += 1
            resid_d = round(r["ms"] - g["gateway_duration_ns"], 1)
            # An execute charges the exec floor to Sandswap; a file tool
            # spawns no process — its whole warden layer is the command.
            charged = min(floor, ex) if r["name"] == "execute" else 0.0
            own_d = round(g["gateway_duration_ns"] - sl, 1) + round(sl - ex, 1) + round(charged, 1)
            cmd_d = round(ex - charged, 1)
            residual_total += resid_d
            own_total += own_d
            command_total += cmd_d
            resid_s, own_s, cmd_s = f"{resid_d:.1f} ms", f"{own_d:.1f} ms", f"{cmd_d:.1f} ms"
        else:
            # Sandswap tools that report no server layers (list_sandfs,
            # exec_status, exec_kill, ...): the client time cannot be
            # attributed, so it stays unsplit and out of the residual total.
            resid_s, own_s, cmd_s = f"(not split) {tot_s}", "—", "—"   # number stays column-aligned
        print(f"{label:<{L}} {tot_s:>9} {resid_s:>21} {own_s:>12} {cmd_s:>12}")
    tilde = "~" if n_measured < n_sw else ""
    print("-" * R)
    print(f"{'total':<{L}} {f'{total_ms:.1f} ms':>9} {f'{tilde}{residual_total:.1f} ms':>21} "
          f"{f'{own_total:.1f} ms':>12} {f'{command_total:.1f} ms':>12}")
    print()
    if floor:
        note = (f"`execute`'s ② includes the exec floor ({floor:.1f} ms `sh -c :` median of 30, "
                "mount + fork/execve + shell start); file tools spawn no process — their "
                "warden I/O is ③, exec floor 0")
    else:
        note = ("exec floor not measured: the exec layer is shown entirely under ③ "
                "(see the note at the top)")
    print(textwrap.fill(note, width=96, initial_indent="  ", subsequent_indent="  "))
    note = ("The Claude Code ↔ Sandswap hop pays a fresh MCP connection per call (TCP + TLS handshake "
            "+ initialize); on a kept-alive connection it is ~0.5 ms (see docs/benchmark).")
    print(textwrap.fill(note, width=96, initial_indent="  ", subsequent_indent="  "))


if __name__ == "__main__":
    main()
