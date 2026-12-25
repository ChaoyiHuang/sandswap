#!/usr/bin/env bash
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
# overlay-rw.sh — the writable-root (`mode=overlay-rw`) battery:
#   * create is metadata-only (rootfs-upper + template stamp, no data copy)
#   * system-path writes (the package-install surface) persist per SandFS
#   * /workspace and /home/agent keep their existing writable semantics
#   * a second SandFS from the same template sees none of the first's writes
#   * cold VM switch + remount preserves the upper
#   * hidden metadata, truncation, hard-link/open-unlink snapshots and xattr
#     quota recovery across VMM restart
#   * swap-template is workspace-only: /workspace survives, /home/agent and
#     the root upper are reset, the new template's files are live
#   * freeze/save-template are refused; the base template stays pinned
#   * (when output/rootfs-ubuntu exists) a real apt install runs and survives
#     a cold switch
#
# Usage: sudo bash e2e/overlay-rw.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NETWORK_BACKEND="${NETWORK_BACKEND:-bridge}"
SANDLOT_POOL="small:2"
LEASE_MS="${LEASE_MS:-1000}"
TEMPLATE_DIR="${TEMPLATE_DIR:-/tmp/sandswap-overlay-rw}"
FLAT_TEMPLATE_DIR="${FLAT_TEMPLATE_DIR:-/tmp/sandswap-overlay-rw-flat}"
OVERLAY_RW_APT="${OVERLAY_RW_APT:-1}"
source "$ROOT/e2e/common.sh"

tc_use_output_binaries

cleanup() {
    local exit_code=$?
    tc_cleanup_default
    rm -rf "$TEMPLATE_DIR" "$FLAT_TEMPLATE_DIR" 2>/dev/null || true
    exit "$exit_code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

log_section "Phase 0: Pre-flight"
tc_check_root
tc_check_tools gcc
tc_check_artifacts gateway sandlot sandvmm vmlinux.bin initramfs.cpio.gz
tc_ensure_dev_nodes
[[ -d "$OUTPUT/rootfs-template" ]] || { log_error "missing output/rootfs-template"; exit 1; }
log_pass "artifacts present"
tc_check_kvm

log_section "Phase 1: Environment"
tc_clean_environment
if [[ "$NETWORK_BACKEND" == "bridge" ]]; then
    tc_setup_host_network
fi
ss_prepare_shared_dir "$TEMPLATE_DIR"
ss_seed_template "$OUTPUT/rootfs-template" "$TEMPLATE_DIR/app/v1"
ss_seed_template "$OUTPUT/rootfs-template" "$TEMPLATE_DIR/app/v2"
echo -n "v2" > "$TEMPLATE_DIR/app/v2/TEMPLATE_VERSION"
# A lower-file static executable for the overlay-rw exec diagnostic (the
# warden hot-binds /bin/busybox only when /bin is a real dir, so this file is
# guaranteed to be served by the overlay engine, not a hot-bind).
mkdir -p "$TEMPLATE_DIR/app/v1/usr/bin"
cp "$OUTPUT/rootfs-template/bin/busybox" "$TEMPLATE_DIR/app/v1/usr/bin/static-busybox"
chmod 755 "$TEMPLATE_DIR/app/v1/usr/bin/static-busybox"
# busybox dispatches on the basename of argv[0], so the direct-exec paths
# must themselves be applet names. /usr/bin/echo is a lower symlink; the
# upper copies below use /usr/bin/printf and /usr/bin/expr.
ln -sf static-busybox "$TEMPLATE_DIR/app/v1/usr/bin/echo"
gcc -static -O2 -Wall -o "$TEMPLATE_DIR/app/v1/usr/bin/ovl-metadata" \
    "$ROOT/e2e/overlay-rw-metadata.c"
mkdir -p "$TEMPLATE_DIR/app/v1/ovl-merged"
# The shared template tree may pass setgid on to new subdirectories.
chmod 00755 "$TEMPLATE_DIR/app/v1/ovl-merged"
echo "lower" > "$TEMPLATE_DIR/app/v1/ovl-merged/lower"
echo "prefix" > "$TEMPLATE_DIR/app/v1/ovl-merged/shorten"
echo "lower" > "$TEMPLATE_DIR/app/v1/etc/ovl-truncate"
chmod 0644 "$TEMPLATE_DIR/app/v1/etc/ovl-truncate"
if [[ -x /tmp/ovlprobe ]]; then
    cp /tmp/ovlprobe "$TEMPLATE_DIR/app/v1/usr/bin/ovlprobe"
    chmod 755 "$TEMPLATE_DIR/app/v1/usr/bin/ovlprobe"
fi
if [[ "$OVERLAY_RW_APT" == "1" && -d "$OUTPUT/rootfs-ubuntu" ]]; then
    log_step "Seeding the Ubuntu templates for the apt phase..."
    ss_seed_template "$OUTPUT/rootfs-ubuntu" "$TEMPLATE_DIR/ubuntu/v1"
    cp "$OUTPUT/rootfs-template/bin/busybox" "$TEMPLATE_DIR/ubuntu/v1/usr/bin/static-busybox"
    chmod 755 "$TEMPLATE_DIR/ubuntu/v1/usr/bin/static-busybox"
    ln -sf static-busybox "$TEMPLATE_DIR/ubuntu/v1/usr/bin/echo"
    rm -rf "$FLAT_TEMPLATE_DIR"
    ss_seed_template "$OUTPUT/rootfs-ubuntu" "$FLAT_TEMPLATE_DIR/ubuntu/v1"
    TC_FLAT_TEMPLATES="$FLAT_TEMPLATE_DIR"
    log_pass "ubuntu:v1 ready (overlay) + ubuntu:v1 ready (flat diagnostic)"
else
    log_info "apt phase disabled (OVERLAY_RW_APT=$OVERLAY_RW_APT or no output/rootfs-ubuntu)"
fi

log_section "Phase 2: Start stack"
CERT_DIR="${CERT_DIR:-$DEPLOY_DIR/certs}"
tc_gen_certs
tc_attach_vsockguard
tc_start_gateway
tc_start_sandlot -overlayfs-templates "$TEMPLATE_DIR"
tc_wait_health
tc_wait_pool_ready 2
log_pass "stack up (gateway + sandlot, small:2 pool)"

# ── helpers ─────────────────────────────────────────────────────────
# Code execs delegate to the shared gateway client (body escaping, bounded
# timeout, retry_after_ms pacing); the thin wrapper only pins this suite's
# 200 s default. The argv form has no shared helper yet, so it builds the
# same body with ss_json_build and the shared retryable predicate.
ovl_exec() { # <api_key> <sandfs_id> <code> [timeout_sec]
    ss_gw_exec_raw "$1" "$2" "$3" "${4:-200}" 3
}
exec_argv() { # <api_key> <sandfs_id> <argv_json> [timeout_sec]
    local key="$1" sid="$2" argv="$3" tmo="${4:-60}" resp try wait_ms
    for try in 1 2 3; do
        resp=$(ss_json_build "sandfs_id=$sid" "argv:=$argv" "timeout:=$tmo" \
            | curl -s -m $((tmo + 15)) -X POST "$GATEWAY_URL/agent/execute" \
                -H "Authorization: Bearer $key" -H "Content-Type: application/json" \
                -d @- 2>/dev/null) || resp='{}'
        if [[ "$try" -lt 3 ]] && ss_body_retryable "$resp"; then
            wait_ms=$(ss_body_retry_after_ms "$resp" 1000)
            sleep "$(python3 -c "print(min($wait_ms,10000) / 1000)")"
            continue
        fi
        echo "$resp"
        return 0
    done
}

resp_stdout() { echo "$1" | python3 -c "import sys,json; print(json.load(sys.stdin).get('stdout',''))" 2>/dev/null || echo ""; }
resp_exit()   { echo "$1" | python3 -c "import sys,json; print(json.load(sys.stdin).get('exit_code',-1))" 2>/dev/null || echo "-1"; }

http_code_body() { # <method> <url> [body] -> HTTP_CODE/HTTP_BODY globals
    local out; out=$(mktemp)
    local args=(-s -m 120 -o "$out" -w '%{http_code}' -X "$1" "$2" -H 'Content-Type: application/json')
    if [[ -n "${3:-}" ]]; then
        args+=(-d "$3")
    fi
    HTTP_CODE=$(curl "${args[@]}" 2>/dev/null || true)
    HTTP_BODY=$(cat "$out"); rm -f "$out"
}

create_rw() { # <name> <template> -> sets RW_ID/RW_KEY/RW_VOL/RW_RESP
    RW_RESP=$(tc_create_agent_and_sandfs "$1" "$2" "overlay-rw" || echo '{"error":"create failed"}')
    RW_ID=$(json_val "$RW_RESP" "sandfs_id")
    RW_KEY=$(json_val "$RW_RESP" "api_key")
    RW_VOL=$(json_val "$RW_RESP" "rootfs_path")
    if [[ -z "$RW_ID" || -z "$RW_KEY" ]]; then
        fail "create overlay-rw sandfs ($1): $RW_RESP"
        exit 1
    fi
    pass "overlay-rw SandFS created: $RW_ID ($1)"
}

# ══════════════════════════════════════════════════════════════════
log_section "Phase 3: Create layout and per-SandFS system writes"
# ══════════════════════════════════════════════════════════════════
create_rw "rw-a" "app:v1"
A_ID="$RW_ID"; A_KEY="$RW_KEY"; A_VOL="$RW_VOL"

[[ -d "$A_VOL/rootfs-upper" ]] && pass "rootfs-upper exists" || fail "rootfs-upper missing"
[[ -f "$A_VOL/rootfs-upper/.sandswap-template" ]] && pass "upper template stamp exists" || fail "upper template stamp missing"
[[ "$(cat "$A_VOL/rootfs-upper/.sandswap-template" 2>/dev/null)" == "app:v1" ]] \
    && pass "upper stamp = app:v1" || fail "upper stamp mismatch"
[[ "$(cat "$A_VOL/.template")" == "app:v1" ]] && pass ".template = app:v1" || fail ".template mismatch"
# Creation moves no template bytes: the upper holds only its stamp before the
# first write (metadata may add .sandswap-meta at activation).
UPPER_ENTRIES=$(find "$A_VOL/rootfs-upper" -mindepth 1 -maxdepth 1 | wc -l)
[[ "$UPPER_ENTRIES" -le 2 ]] && pass "upper is metadata-only before writes ($UPPER_ENTRIES entries)" \
    || fail "upper already carries $UPPER_ENTRIES entries"

VM=$(ovl_exec "$A_KEY" "$A_ID" "set -e; echo system-write > /etc/rw-test; mkdir -p /usr/local/bin; echo tool > /usr/local/bin/rw-tool; chmod 755 /usr/local/bin/rw-tool; echo work > /workspace/w.txt; echo home > /home/agent/h.txt; cat /etc/rw-test; cat /usr/local/bin/rw-tool; cat /workspace/w.txt; cat /home/agent/h.txt")
[[ "$(resp_exit "$VM")" == "0" ]] && pass "system/workspace/home writes succeeded" || { fail "writes failed: $VM"; }
for token in system-write tool work home; do
    echo "$(resp_stdout "$VM")" | grep -q "$token" || fail "missing output token $token"
done

# In-guest probe (runs from /tmp tmpfs): open/fstat/mmap/execve of a lower
# file through our overlay.
if [[ -x /tmp/ovlprobe ]]; then
    PROBE=$(ovl_exec "$A_KEY" "$A_ID" "cp /usr/bin/ovlprobe /tmp/ovlprobe && chmod +x /tmp/ovlprobe && /tmp/ovlprobe 2>&1")
    log_info "ovlprobe: $(resp_stdout "$PROBE")"; log_info "ovlprobe raw: $PROBE"
fi
# Guest-visible read of the lower static file (the shell is hot-bound; the
# read traverses our overlay's lower open/read path).
READ=$(ovl_exec "$A_KEY" "$A_ID" "wc -c < /usr/bin/static-busybox; head -c 4 /usr/bin/static-busybox | od -An -tx1")
READ_OUT=$(resp_stdout "$READ")
echo "$READ_OUT" | grep -q "7f 45 4c 46" && pass "guest reads the lower ELF through the overlay" || fail "lower ELF read failed: $READ_OUT"
# Copy the lower file into the upper, then exec the upper copy as the
# busybox `printf` applet.
COPY=$(ovl_exec "$A_KEY" "$A_ID" "cp /usr/bin/static-busybox /usr/bin/printf && chmod 755 /usr/bin/printf && echo copied")
echo "$(resp_stdout "$COPY")" | grep -q copied && pass "lower->upper copy works" || fail "lower->upper copy failed: $COPY"
LOWER_EXEC=$(exec_argv "$A_KEY" "$A_ID" '["/usr/bin/echo","lower-static-ok"]')
echo "$(resp_stdout "$LOWER_EXEC")" | grep -q lower-static-ok && pass "lower static exec through the overlay" || fail "lower static exec failed: $LOWER_EXEC"
UPPER_EXEC=$(exec_argv "$A_KEY" "$A_ID" '["/usr/bin/printf","upper-static-ok"]')
echo "$(resp_stdout "$UPPER_EXEC")" | grep -q upper-static-ok && pass "upper static exec through the overlay" || fail "upper static exec failed: $UPPER_EXEC"
# Known-good static binary: the warden's hot-bound busybox copied into the
# upper through the overlay (the hot-bound copy is proven executable), then
# exec'd as the busybox `expr` applet.
KG=$(ovl_exec "$A_KEY" "$A_ID" "cp /bin/busybox /usr/bin/expr && chmod 755 /usr/bin/expr && echo kg-copied")
echo "$(resp_stdout "$KG")" | grep -q kg-copied && pass "known-good busybox copied to the upper" || fail "kg copy failed: $KG"
KG_EXEC=$(exec_argv "$A_KEY" "$A_ID" '["/usr/bin/expr","kg-static-ok"]')
echo "$(resp_stdout "$KG_EXEC")" | grep -q kg-static-ok && pass "known-good static exec through the overlay" || fail "known-good static exec failed: $KG_EXEC"
[[ -f "$A_VOL/rootfs-upper/etc/rw-test" ]] && pass "/etc write landed in the upper" || fail "no upper /etc/rw-test"
[[ ! -e "$TEMPLATE_DIR/app/v1/etc/rw-test" ]] && pass "template lower untouched" || fail "write leaked into the template"
SUID=$(find "$A_VOL/rootfs-upper" -type f -perm /6000 2>/dev/null | wc -l)
[[ "$SUID" -eq 0 ]] && pass "no host SUID bits in the upper" || fail "$SUID host SUID entries in the upper"

# An open fd to an unlinked file must keep the OLD inode: the recreated path
# gets a fresh FUSE nodeid, so the fd's reads and fstat are not aliased by the
# new file.
OFD=$(ovl_exec "$A_KEY" "$A_ID" "echo old > /etc/oldfd; exec 3</etc/oldfd; rm /etc/oldfd; echo new > /etc/oldfd; IFS= read -r line <&3; echo fd=\$line; cat /etc/oldfd; exec 3<&-")
OFD_OUT=$(resp_stdout "$OFD")
if echo "$OFD_OUT" | grep -q "fd=old" && echo "$OFD_OUT" | grep -qx "new"; then
    pass "open fd keeps the unlinked file (fresh nodeid on recreate)"
else
    fail "unlink/recreate aliased the old fd: $OFD"
fi

# Metadata persistence: many created files with a non-default mode; the mode
# is a virtual override, so it must survive the cold remount below.
MANY=$(ovl_exec "$A_KEY" "$A_ID" "mkdir -p /etc/ovl-many; i=0; while [ \$i -lt 300 ]; do echo x > /etc/ovl-many/f\$i; chmod 600 /etc/ovl-many/f\$i; i=\$((i+1)); done; echo many-done")
echo "$(resp_stdout "$MANY")" | grep -q many-done && pass "300 chmod'ed files created" || fail "many-files create failed: $MANY"

# ══════════════════════════════════════════════════════════════════
log_section "Phase 4: Cross-instance isolation and cold remount"
# ══════════════════════════════════════════════════════════════════
create_rw "rw-b" "app:v1"
B_ID="$RW_ID"; B_KEY="$RW_KEY"; B_VOL="$RW_VOL"
VM_B=$(ovl_exec "$B_KEY" "$B_ID" "if [ -e /etc/rw-test ]; then echo LEAK; else echo ABSENT; fi; ls /usr/local/bin/rw-tool 2>/dev/null || true")
echo "$(resp_stdout "$VM_B")" | grep -q ABSENT && pass "second instance does not see the first upper" || fail "cross-instance leak: $VM_B"
echo "$(resp_stdout "$VM_B")" | grep -q LEAK && fail "cross-instance upper leak"

# Force rw-a back cold (the small:2 pool must reuse the VM it gave to rw-b).
VM_A=$(ovl_exec "$A_KEY" "$A_ID" "cat /etc/rw-test; cat /workspace/w.txt; cat /home/agent/h.txt")
[[ "$(resp_exit "$VM_A")" == "0" ]] && pass "cold remount after switch" || fail "cold remount failed: $VM_A"
for token in system-write work home; do
    echo "$(resp_stdout "$VM_A")" | grep -q "$token" || fail "cold remount lost $token"
done
MODE=$(ovl_exec "$A_KEY" "$A_ID" "stat -c %a /etc/ovl-many/f299")
MODE_OUT=$(resp_stdout "$MODE" | tr -d '[:space:]')
[[ "$MODE_OUT" == "600" ]] && pass "chmod survives the cold remount" || fail "chmod lost after remount: $MODE"
# COW metadata commits asynchronously; wait for the idle release to flush.
tc_wait_pool_ready 2
META_PATH="$A_VOL/rootfs-upper/.sandswap-meta"
if [[ -e "$META_PATH" ]]; then
    META_BYTES=$(stat -c %s "$META_PATH")
else
    META_BYTES=0
fi
if [[ "$META_BYTES" -gt 0 && "$META_BYTES" -lt $((12 * 1024 * 1024)) ]]; then
    pass "metadata bounded ($META_BYTES bytes)"
else
    fail "metadata size unexpected: $META_BYTES (upper: $(ls -A "$A_VOL/rootfs-upper" 2>/dev/null | tr '\n' ' '))"
fi

# ══════════════════════════════════════════════════════════════════
log_section "Phase 4b: Writable metadata through release and VMM restart"
create_rw "rw-metadata" "app:v1"
META_VOL=$RW_VOL
touch "$META_VOL/rootfs-upper/.sandswap-meta.tmp"
chown --reference="$META_VOL/rootfs-upper" "$META_VOL/rootfs-upper/.sandswap-meta.tmp"
check_guest_metadata() {
    local result
    result=$(ovl_exec "$RW_KEY" "$RW_ID" "/usr/bin/ovl-metadata $1 2>&1")
    if [[ "$(resp_exit "$result")" == 0 && "$(resp_stdout "$result")" == metadata-ok ]]; then
        pass "$2"
    else
        fail "$2 failed: $result"
        exit 1
    fi
}
check_guest_metadata write "hidden metadata, O_TRUNC, directory move, hard links, open unlink, xattr ENOSPC and reclaim"
tc_wait_pool_ready 2
[[ -s "$META_VOL/rootfs-upper/.sandswap-meta" ]] && pass "dirty COW metadata persisted on release" \
    || fail "missing metadata after release"
check_guest_metadata verify "mode, owner and moved xattrs survive revoke and reattach"
tc_wait_pool_ready 2

# Retire only this suite's clean pool and wait for replacement processes.
mapfile -t old_vm_pids < <(tc_run_vm_pids)
[[ ${#old_vm_pids[@]} -eq 2 ]] || { fail "expected two test VMMs"; exit 1; }
for pid in "${old_vm_pids[@]}"; do
    [[ "$(ps -o ppid= -p "$pid" | tr -d ' ')" == "$SANDLOT_PID" ]] \
        || { fail "unexpected VMM parent"; exit 1; }
done
# sandvmm masks SIGTERM. Simulate process loss after a clean release.
kill -KILL "${old_vm_pids[@]}"
for pid in "${old_vm_pids[@]}"; do
    for _ in {1..100}; do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
    done
    if kill -0 "$pid" 2>/dev/null; then fail "old VMM $pid did not exit"; exit 1; fi
done
for _ in {1..150}; do
    [[ $(tc_run_vm_pids | wc -l) -eq 2 ]] && break
    sleep 1
done
[[ $(tc_run_vm_pids | wc -l) -eq 2 ]] || { fail "replacement VMMs did not start"; exit 1; }
tc_wait_pool_ready 2
check_guest_metadata verify "reclaimed capacity and virtual metadata survive VMM restart"
[[ "$(cat "$TEMPLATE_DIR/app/v1/etc/ovl-truncate")" == lower ]] \
    && pass "O_TRUNC left the template unchanged" || fail "O_TRUNC changed the template"

# ══════════════════════════════════════════════════════════════════
log_section "Phase 5: Workspace-only template swap"
# ══════════════════════════════════════════════════════════════════
http_code_body POST "$HUMAN_URL/human/sandfs/$A_ID/swap-template" '{"template_ref":"app:v2","home":"keep"}'
[[ "$HTTP_CODE" == "400" ]] && pass "swap keep refused (400)" || fail "swap keep: expected 400, got $HTTP_CODE ($HTTP_BODY)"
http_code_body POST "$HUMAN_URL/human/sandfs/$A_ID/swap-template" '{"template_ref":"app:v2"}'
[[ "$HTTP_CODE" == "200" ]] && pass "swap reset accepted" || fail "swap reset: expected 200, got $HTTP_CODE ($HTTP_BODY)"
[[ "$(cat "$A_VOL/.template")" == "app:v2" ]] && pass ".template moved to app:v2" || fail ".template not moved"
[[ "$(cat "$A_VOL/rootfs-upper/.sandswap-template" 2>/dev/null)" == "app:v2" ]] \
    && pass "upper recreated with the new stamp" || fail "upper stamp not refreshed"

VM=$(ovl_exec "$A_KEY" "$A_ID" "set -e; test -e /TEMPLATE_VERSION && echo V2; test ! -e /etc/rw-test && echo UPPER_RESET; test ! -e /home/agent/h.txt && echo HOME_RESET; cat /workspace/w.txt")
[[ "$(resp_exit "$VM")" == "0" ]] && pass "post-swap exec" || fail "post-swap exec failed: $VM"
OUT=$(resp_stdout "$VM")
echo "$OUT" | grep -q V2 && pass "new template rootfs is live" || fail "v2 marker missing: $OUT"
echo "$OUT" | grep -q UPPER_RESET && pass "root upper reset" || fail "root upper survived: $OUT"
echo "$OUT" | grep -q HOME_RESET && pass "/home/agent reset" || fail "/home survived: $OUT"
echo "$OUT" | grep -q work && pass "/workspace carried over" || fail "/workspace lost: $OUT"

# ══════════════════════════════════════════════════════════════════
log_section "Phase 5b: same-ref detach/attach is still workspace-only"
# ══════════════════════════════════════════════════════════════════
SAME_SEED=$(ovl_exec "$A_KEY" "$A_ID" "echo upper > /etc/same-ref-upper && echo home > /home/agent/same-ref-home && echo work > /workspace/same-ref-work && echo seeded")
echo "$(resp_stdout "$SAME_SEED")" | grep -q seeded && pass "same-ref markers seeded" || fail "same-ref seed failed: $SAME_SEED"
http_code_body POST "$HUMAN_URL/human/sandfs/$A_ID/detach-template" '{"wait_sec":30}'
[[ "$HTTP_CODE" == "200" ]] && pass "detach before same-ref attach" || fail "detach: expected 200, got $HTTP_CODE ($HTTP_BODY)"
http_code_body POST "$HUMAN_URL/human/sandfs/$A_ID/attach-template" '{"template_ref":"app:v2"}'
[[ "$HTTP_CODE" == "200" ]] && pass "same-ref attach accepted" || fail "same-ref attach: expected 200, got $HTTP_CODE ($HTTP_BODY)"
SAME=$(ovl_exec "$A_KEY" "$A_ID" "test ! -e /etc/same-ref-upper && echo UPPER_RESET; test ! -e /home/agent/same-ref-home && echo HOME_RESET; cat /workspace/same-ref-work")
SAME_OUT=$(resp_stdout "$SAME")
[[ "$(resp_exit "$SAME")" == "0" ]] && pass "post-same-ref exec" || fail "post-same-ref exec failed: $SAME"
echo "$SAME_OUT" | grep -q UPPER_RESET && pass "same-ref attach reset the root upper" || fail "upper survived same-ref attach: $SAME_OUT"
echo "$SAME_OUT" | grep -q HOME_RESET && pass "same-ref attach reset /home/agent" || fail "home survived same-ref attach: $SAME_OUT"
echo "$SAME_OUT" | grep -q work && pass "same-ref attach kept /workspace" || fail "workspace lost on same-ref attach: $SAME_OUT"
STASHES=$(find "$A_VOL" -maxdepth 1 -name '.rootfs-upper.pre-swap-*' 2>/dev/null | wc -l)
[[ "$STASHES" -eq 0 ]] && pass "no stale root-upper stashes" || fail "$STASHES stale root-upper stashes left behind"

# ══════════════════════════════════════════════════════════════════
log_section "Phase 6: freeze/save refusal and template pinning"
# ══════════════════════════════════════════════════════════════════
if tc_freeze_sandfs "$A_ID" >/dev/null 2>/tmp/overlay-rw-freeze.err; then
    fail "freeze accepted for overlay-rw"
else
    grep -q "FREEZE_UNSUPPORTED\|freeze" /tmp/overlay-rw-freeze.err && pass "freeze refused" || pass "freeze refused (non-2xx)"
fi
http_code_body POST "$HUMAN_URL/human/sandfs/$A_ID/save-template" '{"template_ref":"never:v1"}'
[[ "$HTTP_CODE" == "409" ]] && pass "save-template refused (409)" || fail "save-template: expected 409, got $HTTP_CODE ($HTTP_BODY)"
http_code_body DELETE "$HUMAN_URL/human/templates/app:v1" '{"mode":"overlay"}'
[[ "$HTTP_CODE" == "409" ]] && pass "base template pinned by overlay-rw" || fail "delete template: expected 409, got $HTTP_CODE ($HTTP_BODY)"

# ══════════════════════════════════════════════════════════════════
log_section "Phase 7: Real apt install (the package-install surface)"
# ══════════════════════════════════════════════════════════════════
if [[ "$OVERLAY_RW_APT" == "1" && -d "$OUTPUT/rootfs-ubuntu" ]]; then
    # Read-only overlay (passthrough) of the busybox template exec'ing the
    # same lower static file our overlay-rw diagnostic uses.
    RO_B=$(tc_create_agent_and_sandfs "ro-busybox" "app:v1" "overlay" || echo '{"error":"create failed"}')
    RO_B_ID=$(json_val "$RO_B" "sandfs_id"); RO_B_KEY=$(json_val "$RO_B" "api_key")
    if [[ -n "$RO_B_ID" && -n "$RO_B_KEY" ]]; then
        RO_B_EXEC=$(exec_argv "$RO_B_KEY" "$RO_B_ID" '["/usr/bin/echo","ro-static-ok"]')
        echo "$(resp_stdout "$RO_B_EXEC")" | grep -q ro-static-ok && pass "RO overlay lower static exec works" || fail "RO overlay lower static exec failed: $RO_B_EXEC"
    else
        fail "RO busybox baseline create failed: $RO_B"
    fi
    # Baseline: the same Ubuntu template in READ-ONLY overlay and flat modes.
    RO_RESP=$(tc_create_agent_and_sandfs "ro-ubuntu" "ubuntu:v1" "overlay" || echo '{"error":"create failed"}')
    RO_ID=$(json_val "$RO_RESP" "sandfs_id"); RO_KEY=$(json_val "$RO_RESP" "api_key")
    if [[ -n "$RO_ID" && -n "$RO_KEY" ]]; then
        RO=$(ovl_exec "$RO_KEY" "$RO_ID" "echo ro-ok; uname -m")
        if [[ "$(resp_exit "$RO")" == "0" ]] && echo "$(resp_stdout "$RO")" | grep -q ro-ok; then
            pass "Ubuntu read-only overlay baseline exec works"
        else
            fail "Ubuntu read-only overlay baseline exec failed: $RO"
        fi
    else
        fail "Ubuntu read-only overlay baseline create failed: $RO_RESP"
    fi
    # Baseline: the same Ubuntu template in flat mode. If this fails too, the
    # failure is the image/exec environment, not the overlay-rw engine.
    FLAT_RESP=$(tc_create_agent_and_sandfs "flat-ubuntu" "ubuntu:v1" "flat" || echo '{"error":"create failed"}')
    FLAT_ID=$(json_val "$FLAT_RESP" "sandfs_id"); FLAT_KEY=$(json_val "$FLAT_RESP" "api_key")
    if [[ -n "$FLAT_ID" && -n "$FLAT_KEY" ]]; then
        FLAT=$(ovl_exec "$FLAT_KEY" "$FLAT_ID" "echo flat-ok; uname -m")
        if [[ "$(resp_exit "$FLAT")" == "0" ]] && echo "$(resp_stdout "$FLAT")" | grep -q flat-ok; then
            pass "Ubuntu flat baseline exec works"
        else
            fail "Ubuntu flat baseline exec failed: $FLAT"
        fi
    else
        fail "Ubuntu flat baseline create failed: $FLAT_RESP"
    fi
    create_rw "rw-apt" "ubuntu:v1"
    APT_ID="$RW_ID"; APT_KEY="$RW_KEY"; APT_VOL="$RW_VOL"
    # Direct-exec diagnostics: static binary, direct dynamic shell, and the
    # /bin/sh symlink path the warden uses.
    STATIC=$(exec_argv "$APT_KEY" "$APT_ID" '["/usr/bin/echo","static-ok"]')
    echo "$(resp_stdout "$STATIC")" | grep -q static-ok && pass "overlay-rw static exec" || fail "overlay-rw static exec failed: $STATIC"
    DYN=$(exec_argv "$APT_KEY" "$APT_ID" '["/usr/bin/dash","-c","echo direct-dyn"]')
    echo "$(resp_stdout "$DYN")" | grep -q direct-dyn && pass "overlay-rw direct dynamic exec (/usr/bin/dash)" || fail "overlay-rw direct dynamic exec failed: $DYN"
    SH=$(exec_argv "$APT_KEY" "$APT_ID" '["/bin/sh","-c","echo sh-ok"]')
    echo "$(resp_stdout "$SH")" | grep -q sh-ok && pass "overlay-rw /bin/sh symlink exec" || fail "overlay-rw /bin/sh symlink exec failed: $SH"
    DNSCHK=$(ovl_exec "$APT_KEY" "$APT_ID" "cat /etc/resolv.conf 2>&1; getent hosts archive.ubuntu.com 2>&1 | head -1")
    DNS_OUT=$(resp_stdout "$DNSCHK")
    if echo "$DNS_OUT" | grep -q "nameserver" && echo "$DNS_OUT" | grep -q "archive.ubuntu.com"; then
        pass "apt-phase guest DNS works: $(echo "$DNS_OUT" | tr '\n' ' ')"
    else
        fail "apt-phase guest DNS broken: $DNS_OUT"
    fi
    APT=$(ovl_exec "$APT_KEY" "$APT_ID" "export DEBIAN_FRONTEND=noninteractive; { echo '--- resolv at apt exec ---'; cat /etc/resolv.conf 2>&1; getent hosts archive.ubuntu.com 2>&1; } >/tmp/apt.log 2>&1; apt-get update >>/tmp/apt.log 2>&1 && apt-get install -y jq attr acl iputils-ping >>/tmp/apt.log 2>&1 && jq --version" 170)
    if [[ "$(resp_exit "$APT")" == "0" ]] && echo "$(resp_stdout "$APT")" | grep -q "jq-"; then
        pass "apt-get install jq attr acl iputils-ping succeeded: $(resp_stdout "$APT" | tail -1)"
        XATTR=$(ovl_exec "$APT_KEY" "$APT_ID" "echo probe > /etc/xattr-probe; setfattr -n user.ovl -v hello /etc/xattr-probe && getfattr --only-values -n user.ovl /etc/xattr-probe")
        echo "$(resp_stdout "$XATTR")" | grep -q hello && pass "user xattr round-trips through the overlay" \
            || fail "user xattr failed: $XATTR"
        ACL=$(ovl_exec "$APT_KEY" "$APT_ID" "if setfacl -m u:1234:r /etc/xattr-probe 2>/tmp/acl.err; then echo ACCEPTED; else echo REJECTED; fi; cat /tmp/acl.err")
        echo "$(resp_stdout "$ACL")" | grep -q "REJECTED" && pass "POSIX ACL writes are refused until enforced" \
            || fail "POSIX ACL write was accepted: $ACL"
        PING_OK=$(ovl_exec "$APT_KEY" "$APT_ID" "ping -c1 -W2 127.0.0.1")
        [[ "$(resp_exit "$PING_OK")" == "0" ]] && pass "guest ping works (ICMP datagram carve-out)" \
            || fail "guest ping failed: $PING_OK"
        PING_HOST=$(ovl_exec "$APT_KEY" "$APT_ID" "ping -c1 -W2 ${NETWORK_GATEWAY:-10.188.0.1}")
        [[ "$(resp_exit "$PING_HOST")" != "0" ]] && pass "host-side ICMP blocked by the bridge allowlist" \
            || fail "guest reached the host gateway over ICMP: $PING_HOST"
        PING_META=$(ovl_exec "$APT_KEY" "$APT_ID" "ping -c1 -W2 169.254.169.254")
        [[ "$(resp_exit "$PING_META")" != "0" ]] && pass "metadata ICMP blocked" \
            || fail "guest reached metadata over ICMP: $PING_META"
        PING_EXT=$(ovl_exec "$APT_KEY" "$APT_ID" "ping -c1 -W2 1.1.1.1")
        log_info "external ping exit=$(resp_exit "$PING_EXT") (egress policy dependent)"
        APT2=$(ovl_exec "$APT_KEY" "$APT_ID" "jq --version; getfattr --only-values -n user.ovl /etc/xattr-probe; command -v ping")
        APT2_OUT=$(resp_stdout "$APT2")
        echo "$APT2_OUT" | grep -q "jq-" && pass "installed jq survives a cold remount" \
            || fail "jq did not survive the remount: $APT2"
        echo "$APT2_OUT" | grep -q hello && pass "virtual xattr survives a cold remount" \
            || fail "xattr did not survive the remount: $APT2"
        ACL2=$(ovl_exec "$APT_KEY" "$APT_ID" "getfacl -p /etc/xattr-probe 2>/dev/null | grep -c 'user:1234' || true")
        [[ "$(resp_stdout "$ACL2" | tr -d '[:space:]')" == "0" ]] && pass "refused ACL is not stored" \
            || fail "refused ACL appeared after remount: $ACL2"
        echo "$APT2_OUT" | grep -q "/ping$" && pass "setcap-style package (iputils-ping) installed" \
            || fail "iputils-ping install missing: $APT2"
        [[ -e "$APT_VOL/rootfs-upper/usr/bin/jq" ]] && pass "jq landed in the per-SandFS upper" \
            || fail "jq not found in the upper"
        # Reinstall a package that lives in the template LOWER: this forces
        # dpkg to overwrite lower files through copy-up, not just create new
        # upper paths. dpkg -V then checks the installed files' hashes.
        REINST=$(ovl_exec "$APT_KEY" "$APT_ID" "export DEBIAN_FRONTEND=noninteractive; apt-get install --reinstall -y dash >/tmp/reinst.log 2>&1 && /bin/dash -c 'echo reinstall-ok' && dpkg -V dash" 170)
        [[ "$(resp_exit "$REINST")" == "0" ]] && echo "$(resp_stdout "$REINST")" | grep -q reinstall-ok \
            && pass "apt reinstall over lower files (dash) works and dpkg -V is clean" \
            || fail "dash reinstall failed: $REINST"
        # Remove/reinstall exercises whiteouts and name recreation in the upper.
        JQRM=$(ovl_exec "$APT_KEY" "$APT_ID" "export DEBIAN_FRONTEND=noninteractive; apt-get remove -y jq >/tmp/jqrm.log 2>&1; if command -v jq >/dev/null 2>&1; then echo STILL; else echo GONE; fi" 120)
        echo "$(resp_stdout "$JQRM")" | grep -q GONE && pass "apt remove leaves jq absent (whiteout)" \
            || fail "jq survived apt remove: $JQRM"
        JQBACK=$(ovl_exec "$APT_KEY" "$APT_ID" "export DEBIAN_FRONTEND=noninteractive; apt-get install -y jq >/tmp/jqback.log 2>&1 && jq --version" 170)
        echo "$(resp_stdout "$JQBACK")" | grep -q "jq-" && pass "jq reinstalls after remove" \
            || fail "jq reinstall failed: $JQBACK"
        # A larger toolchain install: many files, symlinks, alternatives and
        # maintainer scripts in one package set.
        BIG=$(ovl_exec "$APT_KEY" "$APT_ID" "export DEBIAN_FRONTEND=noninteractive; apt-get install -y build-essential >/tmp/big.log 2>&1 && cc --version | head -1" 300)
        echo "$(resp_stdout "$BIG")" | grep -qi "gcc\|cc (" && pass "larger package set (build-essential) installs" \
            || fail "build-essential install failed: $BIG"
        # COW metadata compacts at explicit sync/release; wait for the idle
        # SandFS to settle before checking the bounded file size.
        tc_wait_pool_ready 2
        META_AFTER=$(stat -c %s "$APT_VOL/rootfs-upper/.sandswap-meta" 2>/dev/null || echo 0)
        [[ "$META_AFTER" -lt $((12 * 1024 * 1024)) ]] && pass "metadata bounded after package churn ($META_AFTER bytes)" \
            || fail "metadata grew past its cap: $META_AFTER"
    else
        fail "apt install failed: $APT"
        log_info "apt log head: $(ovl_exec "$APT_KEY" "$APT_ID" "head -8 /tmp/apt.log 2>/dev/null" | python3 -c "import sys,json;print(json.load(sys.stdin).get('stdout',''))" 2>/dev/null)"
        log_info "apt log tail: $(ovl_exec "$APT_KEY" "$APT_ID" "tail -20 /tmp/apt.log 2>/dev/null" | python3 -c "import sys,json;print(json.load(sys.stdin).get('stdout',''))" 2>/dev/null)"
    fi
else
    log_info "SKIP apt phase"
fi

if [[ "${FAIL_COUNT:-0}" -gt 0 ]]; then
    log_error "$FAIL_COUNT check(s) failed"
    exit 1
fi
log_section "overlay-rw battery complete ($PASS_COUNT checks passed)"
