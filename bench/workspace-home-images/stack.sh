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
# Start or stop an isolated throwaway Sandswap stack for the workspace/home
# image benchmark. Run as root on a disposable test host: the e2e helpers stop
# production sandswap units and container runtimes and wipe the isolated test
# root on stop.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="${SANDSWAP_REPRO_ROOT:-/var/tmp/sandswap-repro}"
ACTION="${1:-start}"

export SANDSWAP_E2E_ROOT="$WORK/root"
export DEPLOY_DIR="$WORK/deploy"
export VOL_ROOT="$WORK/volumes"
export LOG_DIR="$WORK/logs"
export GATEWAY_ADDR=":3001"
export HUMAN_ADDR="127.0.0.1:3100"
export STREAM_ADDR=":9998"
export GATEWAY_URL="http://localhost:3001"
export HUMAN_URL="http://localhost:3100"
export LEASE_MS="${LEASE_MS:-1000}"
export VM_MEMORY_MB="${VM_MEMORY_MB:-512}"
export POOL_SIZE=1
export NETWORK_BACKEND="${NETWORK_BACKEND:-none}"
export SANDLOT_POOL="${SANDLOT_POOL:-exp:1}"
export TC_VCPUS="${TC_VCPUS:-1}"
export TC_MAX_USES=100000
export TC_MAX_MOUNTS=10000
export TC_MAX_DISTINCT_AGENTS=300
export AUTO_REBUILD=0

# shellcheck disable=SC1091
source "$ROOT/e2e/common.sh"

if [[ "$ACTION" == "stop" ]]; then
    tc_cleanup_default
    exit 0
fi

mkdir -p "$WORK"
tc_check_root
tc_check_artifacts gateway sandlot sandvmm vmlinux.bin initramfs.cpio.gz
tc_check_kvm
[[ -d "$OUTPUT/rootfs-template" ]] || {
    echo "missing $OUTPUT/rootfs-template; build the rootfs template first" >&2
    exit 1
}
tc_clean_environment
tc_ensure_dev_nodes
tc_deploy_artifacts
tc_gen_certs

TEMPLATE_DIR="$WORK/overlay-templates"
ss_prepare_shared_dir "$TEMPLATE_DIR"
ss_seed_template "$OUTPUT/rootfs-template" "$TEMPLATE_DIR/app/v1"

tc_start_gateway
tc_wait_health

CFG="$DEPLOY_DIR/sandlot-exp.yaml"
tc_gen_sandlot_config "$CFG"
python3 - "$CFG" "$VM_MEMORY_MB" "$TC_VCPUS" <<'PY'
import re
import sys

path, mem, vcpus = sys.argv[1], sys.argv[2], sys.argv[3]
text = open(path).read()
text = text.replace(
    "specs:\n",
    "specs:\n  exp:\n    vcpus: %s\n    memory_mb: %s\n    exec_slots: 3\n" % (vcpus, mem),
    1,
)
text = re.sub(r"(?m)^pool:.*$", 'pool: "exp:1"', text, count=1)
open(path, "w").write(text)
PY

export TC_SANDLOT_CONFIG="$CFG"
tc_start_sandlot -overlayfs-templates "$TEMPLATE_DIR"
tc_wait_health
tc_wait_pool_ready 1
echo "STACK_READY"
