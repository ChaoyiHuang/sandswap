#!/usr/bin/env bash
# Copyright 2026 Chaoyi Huang. All rights reserved.
#
# SPDX-License-Identifier: BUSL-1.1
#
# Use of this software is governed by the Business Source License
# included in the LICENSE file at the root of this repository.
#
# freeze-save-template.sh — the template-capture freeze contract, end to end.
#
# Pins the explicit on/off state that makes save-template a point-in-time
# copy:
#   1. freeze on gates agent exec/file operations with a retryable 409
#      SANDFS_FROZEN, runs the in-guest preparation sweep (guest-created
#      0700/0600 modes become group-readable) and drains the volume; a sync
#      exec already admitted just before the freeze is waited out, not killed;
#   2. save-template WITHOUT a freeze is refused (409 FREEZE_REQUIRED);
#   3. save-template while frozen succeeds, never copies home/ or workspace/
#      contents, and leaves the live sandbox's private modes untouched — and
#      the captured template BOOTS as an overlay SandFS in which the widened
#      content is readable, the private content is absent, and the template
#      tree is read-only;
#   4. credential-denylisted paths fail the save with the path named — a
#      real file and a symlink at a denied name alike;
#   5. background execs need force:true (the drain kills them);
#   6. unfreeze resumes execution, and save refuses again once unfrozen;
#   7. the frozen ceiling covers the agent-delete cascade: deleting an agent
#      that owns a frozen sandfs is refused up front, nothing is torn down.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NETWORK_BACKEND="${NETWORK_BACKEND:-bridge}"
SANDLOT_POOL="small:2"
LEASE_MS="${LEASE_MS:-1000}"
TEMPLATE_DIR="${TEMPLATE_DIR:-/tmp/sandswap-freeze-templates}"
FLAT_TEMPLATE_DIR="${FLAT_TEMPLATE_DIR:-/tmp/sandswap-freeze-flat}"
source "$ROOT/e2e/common.sh"

tc_use_output_binaries

rm -rf "$FLAT_TEMPLATE_DIR" "$TEMPLATE_DIR"
ss_seed_template "$OUTPUT/rootfs-template" "$FLAT_TEMPLATE_DIR/rootfs/v1"
TC_FLAT_TEMPLATES="$FLAT_TEMPLATE_DIR"

cleanup() {
    local exit_code=$? sid
    for sid in ${A_ID:-} ${B_ID:-} ${C_ID:-} ${O_ID:-}; do
        [[ -n "$sid" ]] || continue
        tc_unfreeze_sandfs "$sid" >/dev/null 2>&1 || true
        tc_delete_sandfs "$sid" >/dev/null 2>&1 || true
    done
    tc_cleanup_default
    rm -rf "$TEMPLATE_DIR" "$FLAT_TEMPLATE_DIR" 2>/dev/null || true
    exit "$exit_code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ── helpers ─────────────────────────────────────────────────────────
HTTP_CODE=""; HTTP_BODY=""
post_json() { # <url> <body> -> HTTP_CODE/HTTP_BODY
    local out
    out=$(mktemp)
    HTTP_CODE=$(curl -s -o "$out" -w '%{http_code}' -X POST "$1" \
        -H 'Content-Type: application/json' -d "$2" 2>/dev/null || true)
    HTTP_BODY=$(cat "$out")
    rm -f "$out"
}

# ops_post <path> <body> -> HTTP_CODE/HTTP_BODY on the exec gateway's agent
# listener with the per-run ops bearer (freeze is an exec-plane ops endpoint).
ops_post() {
    local out
    out=$(mktemp)
    HTTP_CODE=$(curl -s -m 180 $SS_CURL_TLS -o "$out" -w '%{http_code}' -X POST "$GATEWAY_URL$1" \
        -H "Authorization: Bearer $TC_OPS_TOKEN" \
        -H "X-Sandswap-Ops-Token: $TC_OPS_TOKEN" \
        -H 'Content-Type: application/json' -d "$2" 2>/dev/null || true)
    HTTP_BODY=$(cat "$out")
    rm -f "$out"
}

json_field() { # <field> (reads stdin)
    python3 -c "import sys,json; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null || true
}

exec_stdout() { # <raw exec response body> -> the stdout field ("" on a non-JSON/absent field)
    python3 -c "import sys,json
try:
    print(json.load(sys.stdin).get('stdout',''))
except Exception:
    print('')" <<<"$1" 2>/dev/null
}

gw_exec_code() { # <key> <sandfs> <code> [retry] -> sets EXEC_CODE/EXEC_BODY
    local resp
    if [[ "${4:-}" == "retry" ]]; then
        resp=$(tc_gw_exec_retry "$1" "$2" "$3") || true
    else
        resp=$(tc_gw_exec "$1" "$2" "$3") || true
    fi
    EXEC_CODE=$(tc_http_code_of "$resp")
    EXEC_BODY=$(tc_body_of "$resp")
}

log_section "Phase 0: Pre-flight"
tc_check_root
tc_check_artifacts gateway sandlot sandvmm vmlinux.bin initramfs.cpio.gz
tc_check_kvm
tc_ensure_dev_nodes
[[ -d "$OUTPUT/rootfs-template" ]] || { log_error "missing output/rootfs-template (bash build/build.sh rootfs-template)"; exit 1; }
log_pass "artifacts present"

log_section "Phase 1: Environment"
tc_clean_environment
if [[ "$NETWORK_BACKEND" == "bridge" ]]; then
    tc_setup_host_network
fi
ss_prepare_shared_dir "$TEMPLATE_DIR"

log_section "Phase 2: Start stack"
CERT_DIR="${CERT_DIR:-$DEPLOY_DIR/certs}"
tc_gen_certs
tc_attach_vsockguard
tc_start_gateway
tc_start_sandlot -overlayfs-templates "$TEMPLATE_DIR"
tc_wait_health
tc_wait_pool_ready 2
log_pass "stack up (gateway + sandlot, pool $SANDLOT_POOL)"

# ── Phase 3: build guest-created private content ────────────────────
log_section "Phase 3: private content + pre-freeze traffic"
RESP=$(tc_create_agent_and_sandfs "freeze-capture" "rootfs:v1" "flat")
A_ID=$(tc_json_val "$RESP" "sandfs_id")
A_KEY=$(tc_json_val "$RESP" "api_key")
A_ROOTFS=$(tc_json_val "$RESP" "rootfs_path")
[[ -n "$A_ID" && -n "$A_KEY" && -n "$A_ROOTFS" ]] || { log_error "create sandfs: $RESP"; exit 1; }
log_pass "3.1: flat sandfs $A_ID (volume $A_ROOTFS)"

WRITE='
set -e
mkdir -p /var/lib/private /workspace/private /home/agent/.ssh /root/.config
echo guest-secret > /var/lib/private/key
chmod 700 /var/lib/private
chmod 600 /var/lib/private/key
echo tenant-data > /workspace/private/secret.txt
chmod 600 /workspace/private/secret.txt
echo HOME-KEY > /home/agent/.ssh/id_test
chmod 600 /home/agent/.ssh/id_test
echo ok
'
gw_exec_code "$A_KEY" "$A_ID" "$WRITE" retry
[[ "$EXEC_CODE" == "200" ]] || { log_error "3.2: write exec failed ($EXEC_CODE): $EXEC_BODY"; exit 1; }
log_pass "3.2: guest-created 0700/0600 content in the volume"

# ── Phase 4: freeze on ──────────────────────────────────────────────
log_section "Phase 4: freeze on"

# 4.0: a sync exec admitted just before the freeze is WAITED OUT, not refused
# or killed. Start it in the background, wait for the guest to prove it is
# running (marker in /workspace), then freeze. The freeze must block on the
# admission/active-exec wait until the command exits, then prepare+drain.
INFLIGHT_BODY=$(mktemp)
INFLIGHT_CODE_FILE=$(mktemp)
(
    curl -s -m 180 -o "$INFLIGHT_BODY" -w '%{http_code}' -X POST "$GATEWAY_URL/agent/execute" \
        -H "Authorization: Bearer $A_KEY" -H 'Content-Type: application/json' \
        -d "{\"sandfs_id\":\"$A_ID\",\"code\":\"touch /workspace/inflight-freeze && sleep 4 && echo inflight-done\",\"timeout\":30}" \
        > "$INFLIGHT_CODE_FILE" 2>/dev/null
) &
INFLIGHT_PID=$!
for _ in $(seq 1 50); do
    [[ -e "$A_ROOTFS/workspace/inflight-freeze" ]] && break
    sleep 0.1
done
if [[ ! -e "$A_ROOTFS/workspace/inflight-freeze" ]]; then
    kill "$INFLIGHT_PID" 2>/dev/null || true
    wait "$INFLIGHT_PID" 2>/dev/null || true
    rm -f "$INFLIGHT_BODY" "$INFLIGHT_CODE_FILE"
    log_error "4.0: in-flight sync exec did not start (marker missing)"
    exit 1
fi
FREEZE_START_MS=$(date +%s%3N)
ops_post "/ops/sandfs/$A_ID/freeze" '{"on":true,"reason":"e2e capture"}'
FREEZE_WALL_MS=$(( $(date +%s%3N) - FREEZE_START_MS ))
wait "$INFLIGHT_PID"; INFLIGHT_RC=$?
INFLIGHT_HTTP=$(cat "$INFLIGHT_CODE_FILE" 2>/dev/null || true)
INFLIGHT_RESP=$(cat "$INFLIGHT_BODY" 2>/dev/null || true)
INFLIGHT_STATUS=$(json_field status <<<"$INFLIGHT_RESP")
INFLIGHT_STDOUT=$(exec_stdout "$INFLIGHT_RESP")
rm -f "$INFLIGHT_BODY" "$INFLIGHT_CODE_FILE"
if [[ "$HTTP_CODE" == "200" && "$FREEZE_WALL_MS" -ge 2500 \
    && "$INFLIGHT_RC" == "0" && "$INFLIGHT_HTTP" == "200" \
    && "$INFLIGHT_STATUS" == "done" && "$INFLIGHT_STDOUT" == *inflight-done* ]]; then
    log_pass "4.0: in-flight sync exec waited out (freeze ${FREEZE_WALL_MS}ms, exec done)"
else
    log_error "4.0: in-flight exec was not waited out (freeze HTTP $HTTP_CODE wall ${FREEZE_WALL_MS}ms; exec rc=$INFLIGHT_RC HTTP $INFLIGHT_HTTP status=$INFLIGHT_STATUS stdout=$(head -c 120 <<<"$INFLIGHT_STDOUT"))"
    exit 1
fi
[[ "$HTTP_CODE" == "200" ]] || { log_error "4.1: freeze failed ($HTTP_CODE): $HTTP_BODY"; exit 1; }
FROZEN=$(echo "$HTTP_BODY" | json_field frozen)
DRAINED=$(echo "$HTTP_BODY" | json_field drained)
PREP_EXIT=$(echo "$HTTP_BODY" | python3 -c "import sys,json; print(json.load(sys.stdin).get('prep',{}).get('exit_code',''))" 2>/dev/null || true)
[[ "$FROZEN" == "True" && "$DRAINED" == "True" && "$PREP_EXIT" == "0" ]] \
    || { log_error "4.1: freeze result wrong: $HTTP_BODY"; exit 1; }
log_pass "4.1: frozen=true drained=true prep exit 0"

GET_BODY=$(curl -s "$HUMAN_URL/human/sandfs/$A_ID" 2>/dev/null || echo '{}')
[[ "$(echo "$GET_BODY" | json_field frozen)" == "True" ]] \
    || { log_error "4.2: record does not expose frozen: $GET_BODY"; exit 1; }
log_pass "4.2: record exposes frozen=true"

gw_exec_code "$A_KEY" "$A_ID" "echo should-not-run"
[[ "$EXEC_CODE" == "409" && "$EXEC_BODY" == *SANDFS_FROZEN* ]] \
    || { log_error "4.3: frozen exec was not refused with SANDFS_FROZEN ($EXEC_CODE): $EXEC_BODY"; exit 1; }
log_pass "4.3: frozen exec -> 409 SANDFS_FROZEN"

FILE_CODE=$(curl -s -o /tmp/freeze-file-body.$$ -w '%{http_code}' -X POST "$GATEWAY_URL/agent/file" \
    -H "Authorization: Bearer $A_KEY" -H 'Content-Type: application/json' \
    -d "{\"sandfs_id\":\"$A_ID\",\"action\":\"read\",\"path\":\"/etc/os-release\"}" 2>/dev/null || true)
FILE_BODY=$(cat /tmp/freeze-file-body.$$ 2>/dev/null || true)
rm -f /tmp/freeze-file-body.$$
[[ "$FILE_CODE" == "409" && "$FILE_BODY" == *SANDFS_FROZEN* ]] \
    || { log_error "4.4: frozen file op was not refused ($FILE_CODE): $FILE_BODY"; exit 1; }
log_pass "4.4: frozen file op -> 409 SANDFS_FROZEN"

# ── Phase 5: save while frozen is a consistent capture ─────────────
log_section "Phase 5: save while frozen"
post_json "$HUMAN_URL/human/sandfs/$A_ID/save-template" '{"template_ref":"frozen:v1","description":"e2e freeze capture"}'
[[ "$HTTP_CODE" == "200" ]] || { log_error "5.1: save while frozen failed ($HTTP_CODE): $HTTP_BODY"; exit 1; }
SAVE_PATH=$(echo "$HTTP_BODY" | json_field path)
[[ -n "$SAVE_PATH" && -d "$SAVE_PATH" ]] || { log_error "5.1: save path missing: $HTTP_BODY"; exit 1; }
log_pass "5.1: saved frozen:v1 at $SAVE_PATH"

# Guest-created private modes are group-readable in the layer (the prep sweep).
LAYER_KEY_MODE=$(stat -c '%a' "$SAVE_PATH/var/lib/private/key" 2>/dev/null || echo missing)
[[ "$LAYER_KEY_MODE" == "640" ]] \
    || { log_error "5.2: layer key mode = $LAYER_KEY_MODE, want 640 (prep sweep did not widen guest content)"; exit 1; }
LAYER_DIR_MODE=$(stat -c '%a' "$SAVE_PATH/var/lib/private" 2>/dev/null || echo missing)
[[ "$LAYER_DIR_MODE" == "750" ]] \
    || { log_error "5.2: layer dir mode = $LAYER_DIR_MODE, want 750"; exit 1; }
log_pass "5.2: layer carries the widened guest modes (640/750)"

for p in home/agent/.ssh/id_test workspace/private/secret.txt; do
    [[ ! -e "$SAVE_PATH/$p" ]] || { log_error "5.3: private content leaked into the template: $p"; exit 1; }
done
[[ -d "$SAVE_PATH/home/agent" && -d "$SAVE_PATH/workspace" ]] \
    || { log_error "5.3: template skeleton dirs missing"; exit 1; }
[[ ! -e "$SAVE_PATH/.sandfs-id" ]] || { log_error "5.3: volume stamp leaked into the template"; exit 1; }
log_pass "5.3: home/workspace contents absent, skeleton dirs present, stamp stripped"

# The live sandbox's private modes are untouched by the capture.
for p in home/agent/.ssh/id_test workspace/private/secret.txt; do
    LIVE_MODE=$(stat -c '%a' "$A_ROOTFS/$p" 2>/dev/null || echo missing)
    [[ "$LIVE_MODE" == "600" ]] \
        || { log_error "5.4: live mode changed for $p: $LIVE_MODE (want 600)"; exit 1; }
done
log_pass "5.4: live home/workspace modes unchanged (600)"

# ── Phase 5b: the capture serves overlay SandFS ─────────────────────
log_section "Phase 5b: overlay SandFS from the capture"
# The saved ref is mode=overlay: the template's whole purpose is to serve
# overlay instances. Boot one from frozen:v1 and assert the capture contract
# from INSIDE the guest — the layer checks above are on-disk proxies.
RESP=$(tc_create_agent_and_sandfs "freeze-overlay" "frozen:v1" "overlay")
O_ID=$(tc_json_val "$RESP" "sandfs_id")
O_KEY=$(tc_json_val "$RESP" "api_key")
[[ -n "$O_ID" && -n "$O_KEY" ]] || { log_error "5b.1: overlay create from frozen:v1 failed: $RESP"; exit 1; }
log_pass "5b.1: overlay sandfs $O_ID created from frozen:v1"

OEXEC=$(ss_gw_exec_raw "$O_KEY" "$O_ID" '
cat /var/lib/private/key 2>&1 && echo KEY-READABLE || echo KEY-UNREADABLE
[ ! -e /workspace/private/secret.txt ] && [ ! -e /home/agent/.ssh/id_test ] && echo PRIVATE-ABSENT || echo PRIVATE-LEAKED
echo ov > /workspace/ov.txt && cat /workspace/ov.txt && touch /home/agent/probe && echo WRITABLE-OK || echo WRITABLE-FAIL
(echo x > /usr/.freeze-ro-probe) 2>/dev/null && echo RO-VIOLATION || echo RO-OK
echo 5B-DONE' 60 8)
OOUT=$(exec_stdout "$OEXEC")
[[ "$OOUT" == *"guest-secret"* && "$OOUT" == *"KEY-READABLE"* ]] \
    || { log_error "5b.2: widened guest content not readable in the overlay guest: $(echo "$OEXEC" | head -c 400)"; exit 1; }
log_pass "5b.2: guest-created 600 content (widened to 640 by the prep sweep) is readable"
[[ "$OOUT" == *"PRIVATE-ABSENT"* ]] \
    || { log_error "5b.3: private home/workspace content reappeared in the overlay instance: $(echo "$OEXEC" | head -c 400)"; exit 1; }
log_pass "5b.3: private home/workspace content absent from the overlay instance"
[[ "$OOUT" == *"WRITABLE-OK"* ]] \
    || { log_error "5b.4: overlay workspace/home not writable: $(echo "$OEXEC" | head -c 400)"; exit 1; }
log_pass "5b.4: overlay workspace and home are writable"
[[ "$OOUT" == *"RO-OK"* ]] \
    || { log_error "5b.5: template tree is writable in the overlay instance: $(echo "$OEXEC" | head -c 400)"; exit 1; }
log_pass "5b.5: template tree is read-only (kernel-enforced)"

# ── Phase 6: unfreeze resumes; save then requires a freeze ─────────
log_section "Phase 6: unfreeze"
ops_post "/ops/sandfs/$A_ID/freeze" '{"on":false}'
[[ "$HTTP_CODE" == "200" ]] || { log_error "6.1: unfreeze failed ($HTTP_CODE): $HTTP_BODY"; exit 1; }
gw_exec_code "$A_KEY" "$A_ID" "echo resumed" retry
[[ "$EXEC_CODE" == "200" ]] || { log_error "6.2: exec after unfreeze failed ($EXEC_CODE): $EXEC_BODY"; exit 1; }
log_pass "6.1: unfreeze resumed execution"

post_json "$HUMAN_URL/human/sandfs/$A_ID/save-template" '{"template_ref":"unfrozen:v1"}'
[[ "$HTTP_CODE" == "409" && "$HTTP_BODY" == *FREEZE_REQUIRED* ]] \
    || { log_error "6.3: save after unfreeze not refused with FREEZE_REQUIRED ($HTTP_CODE): $HTTP_BODY"; exit 1; }
log_pass "6.2: save without a freeze -> 409 FREEZE_REQUIRED"

# ── Phase 7: credential denylist fails the save ────────────────────
log_section "Phase 7: credential denylist"
RESP=$(tc_create_agent_and_sandfs "freeze-deny" "rootfs:v1" "flat")
B_ID=$(tc_json_val "$RESP" "sandfs_id")
B_KEY=$(tc_json_val "$RESP" "api_key")
[[ -n "$B_ID" && -n "$B_KEY" ]] || { log_error "7.1: create sandfs: $RESP"; exit 1; }
gw_exec_code "$B_KEY" "$B_ID" "mkdir -p /root/.ssh && echo KEY > /root/.ssh/id_test && chmod 600 /root/.ssh/id_test && echo planted" retry
[[ "$EXEC_CODE" == "200" ]] || { log_error "7.1: plant failed ($EXEC_CODE): $EXEC_BODY"; exit 1; }
ops_post "/ops/sandfs/$B_ID/freeze" '{"on":true}'
[[ "$HTTP_CODE" == "200" ]] || { log_error "7.2: freeze failed ($HTTP_CODE): $HTTP_BODY"; exit 1; }
post_json "$HUMAN_URL/human/sandfs/$B_ID/save-template" '{"template_ref":"denied:v1"}'
[[ "$HTTP_CODE" == "409" && "$HTTP_BODY" == *TEMPLATE_CREDENTIAL_DENIED* && "$HTTP_BODY" == *root/.ssh* ]] \
    || { log_error "7.3: denylisted path did not fail the save with TEMPLATE_CREDENTIAL_DENIED ($HTTP_CODE): $HTTP_BODY"; exit 1; }
log_pass "7.1: /root/.ssh fails the save, path named"

# The frozen ceiling covers the agent-delete cascade: refused up front (the
# body names the frozen sandfs), and the sandfs is still there afterwards.
B_AGENT=$(echo "$RESP" | json_field agent_id)
HTTP_CODE=$(curl -s -o /tmp/freeze-agent-del.$$ -w '%{http_code}' -X DELETE "$HUMAN_URL/human/agent/$B_AGENT" 2>/dev/null || true)
HTTP_BODY=$(cat /tmp/freeze-agent-del.$$ 2>/dev/null || true); rm -f /tmp/freeze-agent-del.$$
[[ "$HTTP_CODE" == "409" && "$HTTP_BODY" == *SANDFS_FROZEN* && "$HTTP_BODY" == *"$B_ID"* ]] \
    || { log_error "7.3b: agent delete with a frozen sandfs not refused ($HTTP_CODE): $HTTP_BODY"; exit 1; }
HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' "$HUMAN_URL/human/sandfs/$B_ID" 2>/dev/null || true)
[[ "$HTTP_CODE" == "200" ]] || { log_error "7.3b: frozen sandfs did not survive the refused agent delete ($HTTP_CODE)"; exit 1; }
log_pass "7.3b: agent delete refused with SANDFS_FROZEN, sandfs intact"

ops_post "/ops/sandfs/$B_ID/freeze" '{"on":false}'
[[ "$HTTP_CODE" == "200" ]] || { log_error "7.4: unfreeze failed: $HTTP_BODY"; exit 1; }

# ── Phase 7c: a symlink at a denied name is denied too ─────────────
log_section "Phase 7c: symlink at a denied name"
# The copier preserves in-tree symlinks verbatim, so a credential reached by
# its denied name through a link must fail the save exactly like a real file
# there would.
gw_exec_code "$B_KEY" "$B_ID" "rm -rf /root/.ssh && mkdir -p /var/lib && echo MACHINE api.github.com > /var/lib/.netrc && chmod 600 /var/lib/.netrc && ln -s /var/lib/.netrc /root/.netrc && echo linked" retry
[[ "$EXEC_CODE" == "200" ]] || { log_error "7c.1: plant failed ($EXEC_CODE): $EXEC_BODY"; exit 1; }
ops_post "/ops/sandfs/$B_ID/freeze" '{"on":true}'
[[ "$HTTP_CODE" == "200" ]] || { log_error "7c.2: freeze failed ($HTTP_CODE): $HTTP_BODY"; exit 1; }
post_json "$HUMAN_URL/human/sandfs/$B_ID/save-template" '{"template_ref":"denied-link:v1"}'
[[ "$HTTP_CODE" == "409" && "$HTTP_BODY" == *TEMPLATE_CREDENTIAL_DENIED* && "$HTTP_BODY" == *root/.netrc* ]] \
    || { log_error "7c.3: symlink at a denied name did not fail the save ($HTTP_CODE): $HTTP_BODY"; exit 1; }
log_pass "7c.1: /root/.netrc -> /var/lib/.netrc fails the save, link named"
ops_post "/ops/sandfs/$B_ID/freeze" '{"on":false}'
[[ "$HTTP_CODE" == "200" ]] || { log_error "7c.2: unfreeze failed: $HTTP_BODY"; exit 1; }

# ── Phase 7b: unreadable rootfs entry fails the save (TEMPLATE_UNREADABLE)
log_section "Phase 7b: unreadable entry"
# Root-owned mode-000 file created host-side: the prov identity can neither
# read it nor be compensated by the freeze prep (the daemon is not the host
# owner, so the guest chmod is advisory and the real mode stays 000).
install -m 000 /dev/null "$A_ROOTFS/var/lib/prov-unreadable" \
    || { log_error "7b.1: could not plant the unreadable entry"; exit 1; }
ops_post "/ops/sandfs/$A_ID/freeze" '{"on":true}'
[[ "$HTTP_CODE" == "200" ]] || { log_error "7b.1: re-freeze failed ($HTTP_CODE): $HTTP_BODY"; exit 1; }
post_json "$HUMAN_URL/human/sandfs/$A_ID/save-template" '{"template_ref":"unreadable:v1"}'
[[ "$HTTP_CODE" == "409" && "$HTTP_BODY" == *TEMPLATE_UNREADABLE* && "$HTTP_BODY" == *prov-unreadable* ]] \
    || { log_error "7b.2: unreadable entry did not fail the save with TEMPLATE_UNREADABLE ($HTTP_CODE): $HTTP_BODY"; exit 1; }
log_pass "7b.1: unreadable entry fails the save, path named"
rm -f "$A_ROOTFS/var/lib/prov-unreadable"
post_json "$HUMAN_URL/human/sandfs/$A_ID/save-template" '{"template_ref":"unreadable:v1"}'
[[ "$HTTP_CODE" == "200" ]] || { log_error "7b.3: save after removing the unreadable entry failed ($HTTP_CODE): $HTTP_BODY"; exit 1; }
log_pass "7b.2: removing the entry lets the same frozen capture succeed"
ops_post "/ops/sandfs/$A_ID/freeze" '{"on":false}'
[[ "$HTTP_CODE" == "200" ]] || { log_error "7b.4: unfreeze failed: $HTTP_BODY"; exit 1; }

# ── Phase 8: background execs need force ───────────────────────────
log_section "Phase 8: background exec policy"
RESP=$(tc_create_agent_and_sandfs "freeze-bg" "rootfs:v1" "flat")
C_ID=$(tc_json_val "$RESP" "sandfs_id")
C_KEY=$(tc_json_val "$RESP" "api_key")
[[ -n "$C_ID" && -n "$C_KEY" ]] || { log_error "8.1: create sandfs: $RESP"; exit 1; }
BG=$(tc_gw_exec_retry "$C_KEY" "$C_ID" "sleep 60" '"background":true, "lease_duration":120')
BG_ID=$(echo "$(tc_body_of "$BG")" | json_field exec_id)
[[ -n "$BG_ID" ]] || { log_error "8.1: background exec did not start: $BG"; exit 1; }
log_pass "8.1: background exec $BG_ID running"

ops_post "/ops/sandfs/$C_ID/freeze" '{"on":true}'
[[ "$HTTP_CODE" == "409" && "$HTTP_BODY" == *FREEZE_BUSY* ]] \
    || { log_error "8.2: freeze with an active bg exec not refused ($HTTP_CODE): $HTTP_BODY"; exit 1; }
log_pass "8.2: freeze without force -> 409 FREEZE_BUSY"

ops_post "/ops/sandfs/$C_ID/freeze" '{"on":true,"force":true}'
[[ "$HTTP_CODE" == "200" ]] || { log_error "8.3: forced freeze failed ($HTTP_CODE): $HTTP_BODY"; exit 1; }
log_pass "8.3: forced freeze killed the bg exec and captured"

# Cleanup path: unfreeze C so the trap's delete is accepted.
ops_post "/ops/sandfs/$C_ID/freeze" '{"on":false}' || true

log_section "Result"
log_pass "freeze-save-template: all assertions passed"
