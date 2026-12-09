#!/bin/bash
# Copyright 2026 Chaoyi Huang. All rights reserved.
#
# SPDX-License-Identifier: BUSL-1.1
#
# Use of this software is governed by the Business Source License
# included in the LICENSE file at the root of this repository.
#
# As of the Change Date specified in that file, in accordance with
# the Business Source License, use of this software will be governed
# by the Apache License, Version 2.0.
#
# exec-interface.sh — end-to-end coverage for the agent exec interface
# (HTTP /agent/execute and the MCP execute tool) over the REAL stack
# gateway → gRPC stream → sandlot → warden → chrooted exec in a tinyVM.
#
# What it proves:
#   1. Legacy compatibility: code + language still executes and its response
#      gains only the additive truncation booleans.
#   2. env: merged over the fixed sandbox environment; reserved keys refused.
#   3. cwd: absolute working directory applied inside the chroot (pwd).
#   4. argv: direct exec with NO shell interpretation, the explicit-shell
#      escape hatch, argv[0] PATH lookup, and combined env/cwd.
#   5. background execs accept the same extras (argv + env + cwd).
#   6. validation: code/argv exclusivity, code-or-argv required, reserved env
#      key, relative cwd, invalid env key, empty argv element → 400.
#   7. confinement: cwd=/proc/self/cwd (a procfs magic link that needs no
#      capability) is REFUSED — the exec does not run with a cwd outside its
#      chroot — and the sandbox recovers afterwards.
#   8. output truncation: stdout_truncated/stderr_truncated are reported at
#      the per-stream cap and stdout is bounded.
#   9. MCP: tools/list advertises argv/env/cwd (required sandfs_id only) and
#      the exec-mode guidance in the execute description; tools/call executes
#      both the legacy code form and the argv form.
#
# Prerequisites: built artifacts in output/, /dev/kvm, root.
# Usage: sudo bash e2e/exec-interface.sh

set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VOL_ROOT="${VOL_ROOT:-${SANDSWAP_E2E_ROOT:-/var/lib/sandswap}/volumes}"
LOG_DIR="${LOG_DIR:-/tmp/sandswap-logs}"
GATEWAY_URL="${GATEWAY_URL:-http://localhost:3001}"
DEPLOY_DIR="${DEPLOY_DIR:-${SANDSWAP_E2E_ROOT:-/var/lib/sandswap}}"
POOL_SIZE="${POOL_SIZE:-1}"
# shellcheck disable=SC2034  # consumed by the sourced common.sh across the source boundary
SANDLOT_POOL="small:${POOL_SIZE}"
# shellcheck source=common.sh
source "$ROOT/e2e/common.sh"

tc_use_output_binaries
tc_install_flat_template

cleanup() { tc_cleanup_default; }
trap cleanup EXIT INT TERM

# ── Helpers ────────────────────────────────────────────────────────
# post_json <url> <json-body> — POST with the agent auth headers and leave
# LAST_STATUS / LAST_BODY set. curl transport failure leaves an empty/000
# status so callers fail honestly (never a vacuous pass).
LAST_STATUS=""
LAST_BODY=""
post_json() {
    local url="$1" body="$2" out
    out=$(curl -sS -m 120 -w $'\n%{http_code}' -X POST "$url" \
        -H "Authorization: Bearer $KEY" -H "X-Sandswap-Api-Key: $KEY" \
        -H "Content-Type: application/json" --data-binary "$body" 2>/dev/null) || out=$'\n000'
    LAST_STATUS="${out##*$'\n'}"
    LAST_BODY="${out%$'\n'*}"
}

# jget <field> — scalar JSON field of LAST_BODY (bool as true/false, strings
# raw). Empty on any parse failure.
jget() {
    python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
    v = d.get(sys.argv[1], "")
    print(json.dumps(v) if not isinstance(v, str) else v)
except Exception:
    print("")
' "$1" <<<"$LAST_BODY" 2>/dev/null
}

stdout_has() { jget stdout | grep -qF -- "$1"; }

check_ok() { # <label> [stdout-needle]
    local label="$1" needle="${2:-}"
    if [[ "$LAST_STATUS" != "200" ]]; then
        fail "$label: HTTP ${LAST_STATUS:-?} body=$(head -c 200 <<<"$LAST_BODY")"
        return
    fi
    if [[ -n "$needle" ]] && ! stdout_has "$needle"; then
        fail "$label: stdout missing '$needle' (got: $(jget stdout | head -c 200))"
        return
    fi
    pass "$label"
}

check_400() { # <label> [body-needle]
    local label="$1" needle="${2:-}"
    if [[ "$LAST_STATUS" != "400" ]]; then
        fail "$label: HTTP ${LAST_STATUS:-?} (want 400) body=$(head -c 200 <<<"$LAST_BODY")"
        return
    fi
    if [[ -n "$needle" ]] && ! grep -qF -- "$needle" <<<"$LAST_BODY"; then
        fail "$label: 400 body missing '$needle'"
        return
    fi
    pass "$label"
}

# Request-body builders (python3 = the harness's JSON escaping).
mk_code() { # <code> [language]
    python3 - "$SID" "$1" "${2:-}" <<'PY'
import json, sys
sid, code, lang = sys.argv[1], sys.argv[2], sys.argv[3]
d = {"sandfs_id": sid, "code": code}
if lang:
    d["language"] = lang
print(json.dumps(d))
PY
}

mk_code_extras() { # <code> <language> <env-json|""> <cwd|"">
    python3 - "$SID" "$1" "$2" "$3" "$4" <<'PY'
import json, sys
sid, code, lang, env, cwd = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
d = {"sandfs_id": sid, "code": code}
if lang:
    d["language"] = lang
if env:
    d["env"] = json.loads(env)
if cwd:
    d["cwd"] = cwd
print(json.dumps(d))
PY
}

mk_argv() { # <argv-json> [env-json|""] [cwd|""]
    python3 - "$SID" "$1" "${2:-}" "${3:-}" <<'PY'
import json, sys
sid, argv, env, cwd = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
d = {"sandfs_id": sid, "argv": json.loads(argv)}
if env:
    d["env"] = json.loads(env)
if cwd:
    d["cwd"] = cwd
print(json.dumps(d))
PY
}

mk_argv_bg() { # <argv-json> [env-json|""] [cwd|""] [lease-sec]
    python3 - "$SID" "$1" "${2:-}" "${3:-}" "${4:-60}" <<'PY'
import json, sys
sid, argv, env, cwd, lease = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
d = {"sandfs_id": sid, "argv": json.loads(argv), "background": True, "lease_duration": int(lease)}
if env:
    d["env"] = json.loads(env)
if cwd:
    d["cwd"] = cwd
print(json.dumps(d))
PY
}

mcp_text_stdout() {
    python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
    text = d["result"]["content"][0]["text"]
    print(json.loads(text).get("stdout", ""))
except Exception:
    print("")
' <<<"$LAST_BODY" 2>/dev/null
}

# ── Phase 0: pre-flight + real stack ───────────────────────────────
log_section "Phase 0: Pre-flight"
tc_check_root
tc_preflight_standard python3
tc_check_artifacts gateway sandlot sandvmm vmlinux.bin initramfs.cpio.gz
tc_check_kvm
tc_ensure_dev_nodes
tc_setup_host_network

log_section "Phase 1: Stack up (gateway + sandlot + sandvmm + warden)"
tc_clean_environment
tc_deploy_artifacts
tc_gen_certs
tc_attach_vsockguard
tc_start_gateway
tc_start_sandlot
tc_wait_health
tc_wait_pool_ready "$POOL_SIZE"

tc_create_agent_and_sandfs "exec-iface" "rootfs:v1" "flat" >/dev/null
KEY="$TC_API_KEY"
SID="$TC_SANDFS_ID"
[[ -n "$KEY" && -n "$SID" ]] || { log_error "agent/sandfs creation failed"; exit 1; }
pass "agent + flat SandFS created ($SID)"

# ── Phase 2: legacy code path + env + cwd ──────────────────────────
log_section "Phase 2: legacy code path, env, cwd"
post_json "$GATEWAY_URL/agent/execute" "$(mk_code 'echo legacy-ok' shell)"
check_ok "legacy code+language still executes" "legacy-ok"
if [[ "$(jget stdout_truncated)" == "false" && "$(jget stderr_truncated)" == "false" ]]; then
    pass "legacy response carries the additive truncation booleans (false)"
else
    fail "legacy response truncation booleans wrong: $(head -c 200 <<<"$LAST_BODY")"
fi

post_json "$GATEWAY_URL/agent/execute" "$(mk_code_extras 'printf %s "$GREETING"' shell '{"GREETING":"hello"}' '')"
check_ok "env merged over the fixed sandbox environment" "hello"

post_json "$GATEWAY_URL/agent/execute" "$(mk_code 'mkdir -p /workspace/sub')"
check_ok "workspace subdir created"

post_json "$GATEWAY_URL/agent/execute" "$(mk_code_extras 'pwd' shell '' '/workspace/sub')"
check_ok "cwd applied inside the sandbox chroot" "/workspace/sub"

# ── Phase 3: argv direct-exec semantics ────────────────────────────
log_section "Phase 3: argv direct exec"
post_json "$GATEWAY_URL/agent/execute" "$(mk_argv '["/bin/echo","$GREETING literal"]' '{"GREETING":"hello"}')"
check_ok "argv does not interpret shell metacharacters" '$GREETING literal'

post_json "$GATEWAY_URL/agent/execute" "$(mk_argv '["/bin/sh","-c","printf %s \"$GREETING\""]' '{"GREETING":"hello"}')"
check_ok "explicit shell in argv sees the request env" "hello"

post_json "$GATEWAY_URL/agent/execute" "$(mk_argv '["echo","path-ok"]')"
check_ok "argv[0] PATH lookup inside the sandbox" "path-ok"

post_json "$GATEWAY_URL/agent/execute" "$(mk_argv '["/bin/sh","-c","pwd"]' '' '/workspace/sub')"
check_ok "argv + cwd combined" "/workspace/sub"

# ── Phase 4: background exec accepts argv/env/cwd ──────────────────
log_section "Phase 4: background exec"
post_json "$GATEWAY_URL/agent/execute" "$(mk_argv_bg '["/bin/sh","-c","echo bg-argv > /workspace/bg-argv.txt"]')"
if [[ "$LAST_STATUS" == "200" ]]; then
    EXEC_ID="$(jget exec_id)"
    BG_STATUS="$(jget status)"
    if [[ -n "$EXEC_ID" && "$BG_STATUS" == "running" ]]; then
        pass "background argv exec started ($EXEC_ID)"
    else
        fail "background argv start shape wrong: $(head -c 200 <<<"$LAST_BODY")"
    fi
else
    fail "background argv HTTP ${LAST_STATUS:-?}: $(head -c 200 <<<"$LAST_BODY")"
fi

if [[ -n "${EXEC_ID:-}" ]]; then
    BG_DONE=0
    for _ in $(seq 1 30); do
        post_json "$GATEWAY_URL/agent/exec/status" "$(printf '{"sandfs_id":"%s","exec_id":"%s"}' "$SID" "$EXEC_ID")"
        case "$(jget status)" in
            done|killed|not_found|expired) BG_DONE=1; break ;;
        esac
        sleep 1
    done
    if [[ "$BG_DONE" == "1" ]]; then
        pass "background argv exec reached a terminal status"
    else
        fail "background argv exec did not finish within 30s"
    fi
fi
post_json "$GATEWAY_URL/agent/execute" "$(mk_code 'cat /workspace/bg-argv.txt' shell)"
check_ok "background argv wrote its file" "bg-argv"

# ── Phase 5: validation (400) ──────────────────────────────────────
log_section "Phase 5: request validation"
post_json "$GATEWAY_URL/agent/execute" "$(printf '{"sandfs_id":"%s","code":"true","argv":["/bin/true"]}' "$SID")"
check_400 "code+argv rejected" "mutually exclusive"

post_json "$GATEWAY_URL/agent/execute" "$(printf '{"sandfs_id":"%s"}' "$SID")"
check_400 "neither code nor argv rejected" "code or argv is required"

post_json "$GATEWAY_URL/agent/execute" "$(mk_code_extras 'true' shell '{"HOME":"/x"}' '')"
check_400 "reserved env key rejected" "reserved"

post_json "$GATEWAY_URL/agent/execute" "$(mk_code_extras 'true' shell '' 'relative/dir')"
check_400 "relative cwd rejected" "absolute"

post_json "$GATEWAY_URL/agent/execute" "$(mk_code_extras 'true' shell '{"1BAD":"x"}' '')"
check_400 "invalid env key rejected" "invalid env key"

post_json "$GATEWAY_URL/agent/execute" "$(mk_argv '["/bin/echo",""]')"
check_400 "empty argv element rejected" "is empty"

# ── Phase 6: cwd confinement (procfs magic link) ───────────────────
log_section "Phase 6: cwd magic-link refusal"
# /proc/self/cwd needs no capability; if it were followed after chroot the
# command would run with a cwd outside its root. The warden resolves cwd with
# openat2 RESOLVE_IN_ROOT|RESOLVE_NO_MAGICLINKS and refuses it.
post_json "$GATEWAY_URL/agent/execute" "$(mk_code_extras 'pwd' shell '' '/proc/self/cwd')"
if [[ "$LAST_STATUS" != "200" ]]; then
    pass "cwd=/proc/self/cwd refused (HTTP ${LAST_STATUS:-?})"
else
    fail "cwd=/proc/self/cwd ESCAPED: stdout=$(jget stdout | head -c 200)"
fi

# The refusal fails the spawn; the gateway may clean/unmount the sandfs. A
# normal exec must recover (cold remount allowed) — the confinement failure
# must not wedge the sandscape.
RECOVERED=0
for _ in $(seq 1 40); do
    post_json "$GATEWAY_URL/agent/execute" "$(mk_code 'echo recovered' shell)"
    if [[ "$LAST_STATUS" == "200" ]] && stdout_has "recovered"; then
        RECOVERED=1
        break
    fi
    sleep 1
done
if [[ "$RECOVERED" == "1" ]]; then
    pass "sandbox recovered after the refused cwd"
else
    fail "sandbox did not recover after the refused cwd"
fi

# ── Phase 7: output truncation flags ───────────────────────────────
log_section "Phase 7: output truncation"
post_json "$GATEWAY_URL/agent/execute" "$(mk_code "head -c 2097152 /dev/zero | tr '\\0' 'a'" shell)"
if [[ "$LAST_STATUS" == "200" ]]; then
    TRUNC_OUT="$(jget stdout_truncated)"
    TRUNC_ERR="$(jget stderr_truncated)"
    OUT_LEN="$(python3 -c 'import json,sys; print(len(json.load(sys.stdin).get("stdout","")))' <<<"$LAST_BODY" 2>/dev/null)"
    if [[ "$TRUNC_OUT" == "true" && "$TRUNC_ERR" == "false" && -n "$OUT_LEN" ]] && (( OUT_LEN <= 1200000 )); then
        pass "stdout_truncated reported and stdout bounded ($OUT_LEN bytes)"
    else
        fail "truncation flags/length wrong: out=$TRUNC_OUT err=$TRUNC_ERR len=${OUT_LEN:-?}"
    fi
else
    fail "truncation command HTTP ${LAST_STATUS:-?}: $(head -c 200 <<<"$LAST_BODY")"
fi

# ── Phase 8: MCP schema + calls ────────────────────────────────────
log_section "Phase 8: MCP"
post_json "$GATEWAY_URL/mcp" '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
if [[ "$LAST_STATUS" == "200" ]] && python3 - "$LAST_BODY" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
tools = [t for t in d.get("result", {}).get("tools", []) if t.get("name") == "execute"]
if not tools:
    sys.exit("no execute tool")
t = tools[0]
props = t.get("inputSchema", {}).get("properties", {})
missing = [k for k in ("argv", "env", "cwd") if k not in props]
if missing:
    sys.exit("missing properties: %s" % missing)
if t.get("inputSchema", {}).get("required") != ["sandfs_id"]:
    sys.exit("required != [sandfs_id]")
desc = t.get("description", "")
for want in ("argv[0]", "NO shell", "metacharacters", "python3"):
    if want not in desc:
        sys.exit("description missing %r" % want)
PY
then
    pass "MCP tools/list advertises argv/env/cwd and the exec-mode guidance"
else
    fail "MCP tools/list schema/description wrong: $(head -c 300 <<<"$LAST_BODY")"
fi

post_json "$GATEWAY_URL/mcp" "$(python3 - "$SID" <<'PY'
import json, sys
print(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
    "name": "execute",
    "arguments": {"sandfs_id": sys.argv[1], "code": "echo mcp-legacy", "language": "shell"}}}))
PY
)"
if [[ "$LAST_STATUS" == "200" ]] && [[ "$(mcp_text_stdout)" == "mcp-legacy"* ]]; then
    pass "MCP tools/call legacy code path still works"
else
    fail "MCP legacy call wrong: $(head -c 300 <<<"$LAST_BODY")"
fi

post_json "$GATEWAY_URL/mcp" "$(python3 - "$SID" <<'PY'
import json, sys
print(json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
    "name": "execute",
    "arguments": {"sandfs_id": sys.argv[1], "argv": ["/bin/echo", "mcp-argv-ok"]}}}))
PY
)"
if [[ "$LAST_STATUS" == "200" ]] && [[ "$(mcp_text_stdout)" == "mcp-argv-ok"* ]]; then
    pass "MCP tools/call argv path executes"
else
    fail "MCP argv call wrong: $(head -c 300 <<<"$LAST_BODY")"
fi

# ── Summary ────────────────────────────────────────────────────────
log_section "exec-interface Summary"
echo "  PASS: $PASS_COUNT"
echo "  FAIL: $FAIL_COUNT"
if [[ $FAIL_COUNT -gt 0 ]]; then
    log_error "exec-interface FAILED ($FAIL_COUNT check(s))"
    exit 1
fi
log_pass "exec-interface PASSED ($PASS_COUNT checks)"
exit 0
