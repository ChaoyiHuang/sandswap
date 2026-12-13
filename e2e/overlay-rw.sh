#!/usr/bin/env bash
# Exercise overlay-rw from a standard Ubuntu OCI archive on a dedicated KVM host.
# Set OCI_ARCHIVE to a local ubuntu:24.04 OCI tar, and optionally APT_MIRROR
# or APT_REPO (a preverified local repo with jq and its dependencies).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NETWORK_BACKEND="${NETWORK_BACKEND:-bridge}"
SANDLOT_POOL="medium:1"
VM_MEMORY_MB="${VM_MEMORY_MB:-512}"
LEASE_MS=1500
# Optionally exercise the same HTTP client as latency-benchmark-aiagent.sh
# on matching overlay and overlay-rw Ubuntu volumes and one VM.
if [[ "${RW_BENCH:-0}" == 1 ]]; then
    LEASE_MS=100
    export TC_MAX_USES=100000
    # Match the shipped sandlot unit. The VMM pins a descriptor per live
    # FUSE inode until FORGET, including files in the guest dentry cache.
    if [[ $(ulimit -Sn) != unlimited ]] && (( $(ulimit -Sn) < 65536 )); then
        ulimit -Sn 65536 || { echo "RW_BENCH requires a nofile limit of 65536" >&2; exit 1; }
    fi
fi
OCI_ARCHIVE="${OCI_ARCHIVE:-/tmp/sandswap-oci-cache/ubuntu-24.04-oci.tar}"
source "$ROOT/e2e/common.sh"
tc_use_output_binaries

tc_check_root
tc_check_artifacts gateway sandlot sandvmm vmlinux.bin initramfs.cpio.gz template-tool
tc_ensure_dev_nodes
tc_check_kvm
[[ -s "$OCI_ARCHIVE" ]] || { echo "Set OCI_ARCHIVE to a Ubuntu 24.04 OCI tar" >&2; exit 1; }
tc_clean_environment
TEMPLATE_DIR="$DEPLOY_DIR/overlay-rw-templates"
trap tc_cleanup_default EXIT
if [[ "$NETWORK_BACKEND" == bridge ]]; then tc_setup_host_network; fi
tc_install_flat_template "$DEPLOY_DIR/flat-templates"
ss_prepare_shared_dir "$TEMPLATE_DIR"
"$OUTPUT/template-tool" import "$OCI_ARCHIVE" --name ubuntu --version 24.04 \
    --out "$TEMPLATE_DIR" --group "$(stat -c %g "$TEMPLATE_DIR")"
ss_seed_template "$OUTPUT/rootfs-template" "$TEMPLATE_DIR/next/v1"
CERT_DIR="${CERT_DIR:-$DEPLOY_DIR/certs}"
tc_gen_certs
tc_attach_vsockguard
tc_start_gateway -enable-overlay-rw -max-exec-timeout-sec 240
tc_start_sandlot -overlayfs-templates "$TEMPLATE_DIR"
tc_wait_health
tc_wait_pool_ready 1

run_guest() {
    local key="$1" id="$2" code="$3" resp
    resp=$(ss_gw_exec_raw "$key" "$id" "$code" 210)
    if [[ "$(json_val "$resp" exit_code)" != 0 || "$(json_val "$resp" status)" != done ]]; then
        echo "Guest failure: $resp" >&2
        return 1
    fi
    json_val "$resp" stdout
}
human() {
    local op="$1" body="$2" expected="$3" code
    code=$(curl -sS -m 90 $SS_CURL_TLS -X POST "$HUMAN_URL/human/sandfs/$ID_A/$op" \
        -H 'Content-Type: application/json' -d "$body" -o "$LOG_DIR/$op.json" -w '%{http_code}')
    if [[ "$code" != "$expected" ]]; then
        cat "$LOG_DIR/$op.json" >&2
        echo "unexpected $op HTTP $code" >&2
        return 1
    fi
    pass "$op HTTP $expected"
}

compare_latency() {
    local label="$1" a="$2" b="$3"
    log_step "Latency $label"
    local key_a key_b id_a id_b
    key_a=$(json_val "$a" api_key)
    key_b=$(json_val "$b" api_key)
    id_a=$(json_val "$a" sandfs_id)
    id_b=$(json_val "$b" sandfs_id)
    GATEWAY_URL="$GATEWAY_URL" SANDSWAP_BENCH_MODE=http \
        SANDSWAP_API_KEY_A="$key_a" SANDSWAP_API_KEY_B="$key_b" \
        SANDSWAP_SANDFS_A="$id_a" SANDSWAP_SANDFS_B="$id_b" \
        WARM_N="${WARM_N:-100}" COLD_N="${COLD_N:-50}" \
        SWITCH_GAP_MS="${SWITCH_GAP_MS:-300}" "$OUTPUT/openai-sandswap"
}

if [[ "${RW_BENCH:-0}" == 1 ]]; then
    RO_A=$(tc_create_agent_and_sandfs "ro-a" ubuntu:24.04 overlay)
    RO_B=$(tc_create_agent_and_sandfs "ro-b" ubuntu:24.04 overlay)
    compare_latency overlay "$RO_A" "$RO_B"
fi

A=$(tc_create_agent_and_sandfs "rw-a" ubuntu:24.04 overlay-rw)
B=$(tc_create_agent_and_sandfs "rw-b" ubuntu:24.04 overlay-rw)
ID_A=$(json_val "$A" sandfs_id)
ID_B=$(json_val "$B" sandfs_id)
KEY_A=$(json_val "$A" api_key)
KEY_B=$(json_val "$B" api_key)
VOL_A=$(tc_volume_path "$ID_A")
VOL_B=$(tc_volume_path "$ID_B")
for vol in "$VOL_A" "$VOL_B"; do
    [[ -d "$vol/rootfs-upper/.work" && -d "$vol/workspace" && -d "$vol/home" ]]
    [[ "$(du -sk "$vol/rootfs-upper" | cut -f1)" -lt 1024 ]]
done
pass "Small private uppers over the same imported overlay ref"
if [[ "${RW_BENCH:-0}" == 1 ]]; then
    # Leave B untouched so its first request below still uses mount-only.
    CLEAN=$(tc_create_agent_and_sandfs "rw-c" ubuntu:24.04 overlay-rw)
    compare_latency overlay-rw-clean "$A" "$CLEAN"
fi

run_guest "$KEY_A" "$ID_A" 'set -eu
grep "Ubuntu 24.04" /etc/os-release
grep -q "^nameserver" /etc/resolv.conf
test "$(stat -c %a /dev/null)" = 666
stat -f / >/dev/null
echo project > /workspace/probe
echo user > /home/agent/probe
echo private > /etc/probe
echo temporary > /tmp/probe
test ! -e /.work
test ! -e /.sandswap-meta
test ! -e /.template
if touch /.work; then exit 1; fi
if ln /etc/probe /workspace/hardlink; then exit 1; fi
chmod 0600 /etc/debian_version'
[[ ! -f "$VOL_A/rootfs-upper/etc/debian_version" ]]
[[ ! -e "$VOL_A/rootfs-upper/etc/resolv.conf" ]]
[[ ! -e "$VOL_A/rootfs/etc/probe" ]]
[[ "$(cat "$VOL_A/workspace/probe")" == project ]]
[[ "$(cat "$VOL_A/home/probe")" == user ]]
findmnt -rn -M "$VOL_A/rootfs" -t overlay -O ro
queues=0
for pid in $(pgrep -x sandvmm); do
    grep -Eq '^CapEff:[[:space:]]+0+$' "/proc/$pid/status"
    # The VMM installs its filters per worker thread.
    for task in /proc/"$pid"/task/*; do
        grep -qs '^vfs-' "$task/comm" || continue
        grep -Eq '^CapEff:[[:space:]]+0+$' "$task/status"
        grep -Eq '^Seccomp:[[:space:]]+2$' "$task/status"
        queues=$((queues+1))
    done
done
(( queues > 0 ))
pass "Read-only kernel lower, private root, separate binds, zero host capabilities and seccomp"

human swap-template '{"template_ref":"next:v1","home":"keep"}' 400
human swap-template '{"template_ref":"next:v1","home":"archive"}' 400
human save-template '{"template_ref":"blocked:v1"}' 400
grep -q SANDFS_SAVE_UNSUPPORTED_MODE "$LOG_DIR/save-template.json"
freeze=$(tc_freeze_sandfs "$ID_A" 2>&1 || true)
assert_contains "Freeze refused" "$freeze" SANDFS_FREEZE_FLAT_ONLY

log_step "Installing jq through apt and dpkg"
APT_SED_BLOCK=""
if [[ -n "${APT_REPO:-}" ]]; then
    # For hosts without guest DNS, use an operator-supplied, preverified
    # Ubuntu package set and Packages index. Keep guest apt and dpkg real.
    mkdir "$VOL_A/workspace/apt"
    cp "$APT_REPO"/{Packages,*.deb} "$VOL_A/workspace/apt/"
    chmod 0755 "$VOL_A/workspace/apt"
    chmod 0644 "$VOL_A/workspace/apt/"*
    APT_SED_BLOCK="mkdir -m 0755 /opt/apt
cp /workspace/apt/* /opt/apt/
chmod 0644 /opt/apt/*
mv /etc/apt/sources.list.d/ubuntu.sources /etc/ubuntu.sources
echo 'deb [trusted=yes] file:/opt/apt ./' > /etc/apt/sources.list"
elif [[ -n "${APT_MIRROR:-}" ]]; then
    APT_SED_BLOCK="if [ -f /etc/apt/sources.list.d/ubuntu.sources ]; then
  sed -i \"s|http://archive.ubuntu.com/ubuntu|${APT_MIRROR}|g; s|http://security.ubuntu.com/ubuntu|${APT_MIRROR}|g\" /etc/apt/sources.list.d/ubuntu.sources
fi"
fi
APT_CMD="set -eu
export DEBIAN_FRONTEND=noninteractive
${APT_SED_BLOCK}
apt-get -o Acquire::ForceIPv4=true update -qq || { ls -land /opt/apt* /opt/apt/* /var/lib/apt/lists/partial* /var/lib/apt/lists/partial/* >&2; exit 100; }
apt-get -o Acquire::ForceIPv4=true install -y -qq --no-install-recommends jq
jq --version
echo '{\"ok\":true,\"mode\":\"overlay-rw\"}' | jq -r .mode"
run_guest "$KEY_A" "$ID_A" "$APT_CMD"
TORTURE_CMD='set -eu
# 1. Copy-up modify non-empty base file /etc/profile and /etc/hosts
echo "# sandswap-cow-profile" >> /etc/profile
grep -q "sandswap-cow-profile" /etc/profile
echo "127.0.0.1 sandswap-cow-test" >> /etc/hosts
grep -q "sandswap-cow-test" /etc/hosts

# 2. Delete base file -> whiteout
test -f /etc/issue
rm /etc/issue
test ! -e /etc/issue

# 3. Delete base directory & recreate -> opaque directory
test -d /usr/share/doc/base-files
rm -rf /usr/share/doc/base-files
test ! -e /usr/share/doc/base-files
mkdir /usr/share/doc/base-files
echo "fresh-opaque-only" > /usr/share/doc/base-files/new.txt
ENTRIES=$(ls -A /usr/share/doc/base-files | tr "\n" ",")
test "$ENTRIES" = "new.txt,"

# 4. Cross-layer directory rename (origin redirect)
test -d /usr/share/tabset
ORIG_COUNT=$(ls -A /usr/share/tabset | wc -l)
test "$ORIG_COUNT" -gt 0
mv /usr/share/tabset /usr/share/tabset_moved
test ! -e /usr/share/tabset
MOVED_COUNT=$(ls -A /usr/share/tabset_moved | wc -l)
test "$MOVED_COUNT" -eq "$ORIG_COUNT"

# 5. Cross-layer hardlink (same st_ino & shared content)
ln /etc/passwd /var/tmp/passwd_hl
INO1=$(stat -c %i /etc/passwd)
INO2=$(stat -c %i /var/tmp/passwd_hl)
test "$INO1" = "$INO2"
chmod 0640 /var/tmp/passwd_hl
test "$(stat -c %a /etc/passwd)" = 640

# 6. Virtual chown & chmod (VStat, 0-cap host)
echo "secret-vstat-payload" > /etc/vstat-secret.txt
chown 1000:1000 /etc/vstat-secret.txt
chmod 0400 /etc/vstat-secret.txt
VSTAT_GOT=$(stat -c "%u:%g %a" /etc/vstat-secret.txt)
test "$VSTAT_GOT" = "1000:1000 400"
echo "TORTURE_OK ino=$INO1 moved=$MOVED_COUNT vstat=$VSTAT_GOT"
'
run_guest "$KEY_A" "$ID_A" "$TORTURE_CMD"
sleep 2
# The first request to B must go through mount-only, with no preceding exec.
curl -fsS -m 60 $SS_CURL_TLS -X POST "$GATEWAY_URL/agent/file" \
    -H "Authorization: Bearer $KEY_B" -H "Content-Type: application/json" \
    -d "$(ss_json_build "sandfs_id=$ID_B" action=write path=from-file data=mounted)" > "$LOG_DIR/write.json"
grep -q '"ok":true' "$LOG_DIR/write.json"
run_guest "$KEY_B" "$ID_B" 'set -eu
test "$(cat /workspace/from-file)" = mounted
test ! -f /usr/bin/jq
test ! -e /workspace/probe
test ! -e /home/agent/probe
test ! -e /etc/probe
test -f /etc/issue
test -d /usr/share/tabset'
sleep 2
PERSIST_CMD='set -eu
test "$(cat /workspace/probe)" = project
test "$(cat /home/agent/probe)" = user
test "$(cat /etc/probe)" = private
test ! -e /tmp/probe
jq --version
grep -q "sandswap-cow-test" /etc/hosts
test ! -e /etc/issue
test "$(ls -A /usr/share/doc/base-files | tr "\n" ",")" = "new.txt,"
test ! -e /usr/share/tabset
test -d /usr/share/tabset_moved
test "$(ls -A /usr/share/tabset_moved | wc -l)" -gt 0
test "$(stat -c "%u:%g %a" /etc/vstat-secret.txt)" = "1000:1000 400"
test "$(stat -c %a /etc/passwd)" = 640
test "$(stat -c %a /var/tmp/passwd_hl)" = 640
echo "PERSIST_OK"
'
run_guest "$KEY_A" "$ID_A" "$PERSIST_CMD"
pass "Package and root metadata persist after switching away and back"

if [[ "${RW_BENCH:-0}" == 1 ]]; then
    populate='set -eu
mkdir /etc/bench
i=0
while [ "$i" -lt 1000 ]; do
    echo data > "/etc/bench/$i"
    i=$((i+1))
done'
    run_guest "$KEY_A" "$ID_A" "$populate"
    sleep 1
    run_guest "$KEY_B" "$ID_B" "$populate"
    compare_latency overlay-rw-populated "$A" "$B"
fi

human detach-template '{"wait_sec":45}' 200
[[ -f "$VOL_A/rootfs-upper/usr/bin/jq" && -f "$VOL_A/home/probe" ]]
pin_code=$(curl -sS -m 30 $SS_CURL_TLS -X DELETE "$HUMAN_URL/human/templates/ubuntu:24.04" \
    -H 'Content-Type: application/json' -d '{"mode":"overlay"}' -o "$LOG_DIR/pin.json" -w '%{http_code}')
[[ "$pin_code" == 409 ]]
grep -q TEMPLATE_IN_USE "$LOG_DIR/pin.json"
pass "Template deletion refused while referenced"
human attach-template '{"template_ref":"next:v1","home":"keep"}' 400
human attach-template '{"template_ref":"next:v1"}' 200
run_guest "$KEY_A" "$ID_A" 'set -eu
test "$(cat /workspace/probe)" = project
test ! -e /home/agent/probe
test ! -e /etc/probe
test ! -e /usr/bin/jq
echo next > /etc/probe'
human swap-template '{"template_ref":"ubuntu:24.04","home":"reset","wait_sec":45}' 200
run_guest "$KEY_A" "$ID_A" 'set -eu
test "$(cat /workspace/probe)" = project
test ! -e /etc/probe
test ! -e /usr/bin/jq
test -e /etc/issue'
pass "Attach and one-shot swap preserve only workspace"

# Reuse the same VM across all three export modes.
sleep 2
FLAT=$(tc_create_agent_and_sandfs "flat" rootfs:v1 flat)
run_guest "$(json_val "$FLAT" api_key)" "$(json_val "$FLAT" sandfs_id)" \
    'set -eu; test ! -e /workspace/probe; echo flat > /etc/flat-probe'
sleep 2
RO=$(tc_create_agent_and_sandfs "ro" ubuntu:24.04 overlay)
run_guest "$(json_val "$RO" api_key)" "$(json_val "$RO" sandfs_id)" \
    'set -eu; test ! -e /etc/flat-probe; if touch /etc/probe; then exit 1; fi'
sleep 2
run_guest "$KEY_A" "$ID_A" \
    'set -eu; test ! -e /etc/flat-probe; test "$(cat /workspace/probe)" = project'
pass "overlay-rw, flat and read-only overlay reuse"
[[ "$FAIL_COUNT" -eq 0 ]]
