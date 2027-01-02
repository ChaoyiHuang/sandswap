#!/usr/bin/env python3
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
"""Reproduce the SandFS workspace/home image benchmark from source.

Modes:
  overlay-dir    = overlay, directory bind mounts (baseline)
  overlay-img    = overlay, workspace.img + home.img
  overlay-rw-dir = overlay-rw, directory bind mounts (baseline)
  overlay-rw-img = overlay-rw, workspace.img + home.img

Run as root on a disposable test host with /dev/kvm. The script starts its own
isolated stack, creates a SandFS, creates the image files by hand (provisioner
integration is not part of this WIP), runs the checks, stops the stack, and
writes JSON results under $SANDSWAP_REPRO_ROOT/results/.
"""

import argparse
import base64
import io
import json
import os
import statistics
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(SCRIPT_DIR, "..", ".."))
STACK_SH = os.path.join(SCRIPT_DIR, "stack.sh")
GATEWAY = "http://localhost:3001"
HUMAN = "http://127.0.0.1:3100"


def run(cmd, env=None, timeout=300, check=True):
    return subprocess.run(
        cmd,
        env=env,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=check,
    )


def post_json(url, body, headers=None, timeout=180, retries=5):
    data = json.dumps(body).encode()
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    last = None
    for attempt in range(retries):
        req = urllib.request.Request(url, data=data, headers=hdrs, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as e:
            body_text = e.read()[:500].decode(errors="replace")
            last = f"HTTP {e.code}: {body_text}"
            if e.code in (409, 503) and attempt + 1 < retries:
                time.sleep(1.0)
                continue
            return {"HTTP_ERROR": last}
        except Exception as e:  # connection refused while the stack comes up
            last = str(e)
            if attempt + 1 < retries:
                time.sleep(1.0)
                continue
            return {"HTTP_ERROR": last}
    return {"HTTP_ERROR": str(last)}


def get_json(url, timeout=10):
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        return json.loads(resp.read())


def build_artifacts(work):
    bench_src = os.path.join(SCRIPT_DIR, "bench_io.c")
    bench_bin = os.path.join(work, "bench_io")
    print(f"[repro] compiling {bench_src}", flush=True)
    run(["gcc", "-static", "-O2", "-Wall", "-o", bench_bin, bench_src], timeout=120)
    os.chmod(bench_bin, 0o755)

    archive = os.path.join(work, "bench10k.tar")
    if not os.path.exists(archive):
        print(f"[repro] generating 10k-file tar archive at {archive}", flush=True)
        payload = b"x" * 1024
        with tarfile.open(archive, "w", format=tarfile.GNU_FORMAT) as tf:
            for d in range(100):
                dname = f"arc{d:03d}"
                ti = tarfile.TarInfo(dname)
                ti.type = tarfile.DIRTYPE
                ti.mode = 0o755
                ti.mtime = 1700000000
                tf.addfile(ti)
                for f in range(100):
                    ti = tarfile.TarInfo(f"{dname}/f{f:05d}")
                    ti.size = len(payload)
                    ti.mode = 0o644
                    ti.mtime = 1700000000
                    tf.addfile(ti, io.BytesIO(payload))
    return bench_bin, archive


def start_stack(env):
    print("[repro] starting isolated stack", flush=True)
    res = run(["bash", STACK_SH, "start"], env=env, timeout=300, check=False)
    if res.returncode != 0 or "STACK_READY" not in res.stdout:
        print(res.stdout[-3000:], file=sys.stderr)
        print(res.stderr[-3000:], file=sys.stderr)
        raise RuntimeError("stack start failed")
    print("[repro] stack ready", flush=True)


def stop_stack(env):
    print("[repro] stopping isolated stack", flush=True)
    run(["bash", STACK_SH, "stop"], env=env, timeout=180, check=False)


def create_sandfs(mode, label):
    agent = post_json(
        f"{HUMAN}/human/agent",
        {"name": f"repro-{label}-{int(time.time())}"},
    )
    if "agent_id" not in agent:
        raise RuntimeError(f"agent create failed: {agent}")
    name = f"repro-{label}-{int(time.time())}"
    last = None
    for _ in range(20):
        res = post_json(
            f"{HUMAN}/human/sandfs",
            {
                "agent_id": agent["agent_id"],
                "name": name,
                "template": "app:v1",
                "mode": mode,
            },
        )
        if "sandfs_id" in res and "rootfs_path" in res:
            return {
                "api_key": agent.get("api_key"),
                "agent_id": agent.get("agent_id"),
                "sandfs_id": res.get("sandfs_id"),
                "rootfs_path": res.get("rootfs_path"),
            }
        last = res
        time.sleep(1.0)
    raise RuntimeError(f"sandfs create failed: {last}")


def make_images(vol):
    for name in ("workspace.img", "home.img"):
        path = os.path.join(vol, name)
        run(["truncate", "-s", "256M", path], timeout=60)
        run(
            [
                "mkfs.ext4",
                "-F",
                "-q",
                "-b",
                "4096",
                "-I",
                "256",
                "-O",
                "^orphan_file,^resize_inode",
                "-J",
                "size=4",
                "-E",
                "lazy_itable_init=1,lazy_journal_init=0",
                "-i",
                "8192",
                path,
            ],
            timeout=120,
        )
        run(["chown", "sandvmm:sandlot", path], timeout=30)
        os.chmod(path, 0o660)
    # The original volume directories are no longer used once images exist.
    for name in ("workspace", "home"):
        try:
            os.rmdir(os.path.join(vol, name))
        except OSError as e:
            print(f"[repro] note: rmdir {name}: {e}", flush=True)


def exec_cmd(key, sid, code, timeout_sec=120):
    res = post_json(
        f"{GATEWAY}/agent/execute",
        {
            "sandfs_id": sid,
            "code": code,
            "language": "shell",
            "timeout": timeout_sec,
        },
        headers={"Authorization": f"Bearer {key}"},
        timeout=timeout_sec + 60,
    )
    return res


def upload_file(key, sid, rel_path, local_path):
    data = base64.b64encode(open(local_path, "rb").read()).decode()
    return post_json(
        f"{GATEWAY}/agent/file",
        {
            "sandfs_id": sid,
            "action": "write",
            "path": rel_path,
            "data_base64": data,
        },
        headers={"Authorization": f"Bearer {key}"},
        timeout=180,
    )


def exec_ms(res):
    if "exec_duration_ns" not in res:
        return None
    return round(res["exec_duration_ns"] / 1e6, 3)


def wait_unmount(lease_ms):
    # Leave enough time for the gateway's lease expiry and asynchronous unmount.
    time.sleep(lease_ms / 1000.0 + 0.5)


MODE_TABLE = {
    "overlay-dir": ("overlay", False),
    "overlay-img": ("overlay", True),
    "overlay-rw-dir": ("overlay-rw", False),
    "overlay-rw-img": ("overlay-rw", True),
}


def run_mode(mode_name, bench_bin, archive, work, lease_ms, keep_stack):
    mode, is_img = MODE_TABLE[mode_name]
    env = os.environ.copy()
    env["SANDSWAP_REPRO_ROOT"] = work
    env["LEASE_MS"] = str(lease_ms)
    start_stack(env)
    try:
        cred = create_sandfs(mode, mode_name)
        key, sid, vol = cred["api_key"], cred["sandfs_id"], cred["rootfs_path"]
        print(f"[{mode_name}] sandfs={sid} mode={mode} images={is_img} vol={vol}", flush=True)
        if is_img:
            make_images(vol)

        res = {
            "mode": mode_name,
            "volume_mode": mode,
            "images": is_img,
            "sandfs_id": sid,
            "volume": vol,
            "last_lease_ms": lease_ms,
            "steps": {},
            "checks": {},
        }

        for rel, local in (("bench_io", bench_bin), ("bench10k.tar", archive)):
            up = upload_file(key, sid, rel, local)
            if not up.get("ok"):
                raise RuntimeError(f"upload {rel} failed: {up}")
        prep = exec_cmd(key, sid, "chmod +x /workspace/bench_io; echo ok")
        res["checks"]["prep"] = {"exec_ms": exec_ms(prep), "exit": prep.get("exit_code")}

        # Cold echo samples: each starts after the previous sandbox was unmounted.
        cold_echo = []
        for _ in range(5):
            wait_unmount(lease_ms)
            d = exec_cmd(key, sid, "echo x")
            ms = exec_ms(d)
            if ms is not None:
                cold_echo.append(ms)
        res["cold_echo_ms"] = cold_echo
        res["cold_echo_median_ms"] = (
            round(statistics.median(cold_echo), 3) if len(cold_echo) >= 3 else None
        )

        # Warm short source-file write+read: keep the sandbox mounted between runs.
        d = exec_cmd(key, sid, "echo warm")
        warm_short = []
        short_code = "echo hi > /workspace/short.txt; cat /workspace/short.txt"
        for _ in range(10):
            d = exec_cmd(key, sid, short_code)
            ms = exec_ms(d)
            if ms is not None:
                warm_short.append(ms)
            time.sleep(0.005)
        res["checks"]["warm_short_write"] = {
            "samples_ms": warm_short,
            "median_ms": round(statistics.median(warm_short), 3) if warm_short else None,
            "last_stdout": d.get("stdout", "").strip(),
            "last_exit": d.get("exit_code"),
        }

        # Cold short write+read: cold attach, then one small write and read.
        wait_unmount(lease_ms)
        d = exec_cmd(key, sid, short_code)
        res["checks"]["cold_short_write"] = {
            "exec_ms": exec_ms(d),
            "stdout": d.get("stdout", "").strip(),
            "exit": d.get("exit_code"),
        }

        # First access to /home/agent: triggers the lazy home mount in image mode.
        wait_unmount(lease_ms)
        home_code = "mkdir -p /home/agent/repro && echo home-check > /home/agent/repro/h.txt && cat /home/agent/repro/h.txt"
        d = exec_cmd(key, sid, home_code)
        res["checks"]["home_first_access"] = {
            "exec_ms": exec_ms(d),
            "stdout": d.get("stdout", "").strip(),
            "stderr": d.get("stderr", "").strip()[-300:],
            "exit": d.get("exit_code"),
        }
        d = exec_cmd(key, sid, "cat /home/agent/repro/h.txt")
        res["checks"]["home_warm_read"] = {
            "exec_ms": exec_ms(d),
            "stdout": d.get("stdout", "").strip(),
            "exit": d.get("exit_code"),
        }

        steps = [
            ("single", "/workspace/bench_io single /workspace/single.bin 1024 100"),
            (
                "create10k",
                "mkdir -p /workspace/pack10k && /workspace/bench_io create /workspace/pack10k 100 100 1024 meta",
            ),
            ("pack10k", "/workspace/bench_io tar_create /workspace/pack10k.tar /workspace/pack10k"),
            ("read10k", "/workspace/bench_io read /workspace/pack10k 100 100 1024"),
            ("stat10k", "/workspace/bench_io stat /workspace/pack10k 100 100 1024"),
            ("unlink10k", "/workspace/bench_io unlink /workspace/pack10k 100 100 1024"),
            (
                "extract10k",
                "mkdir -p /workspace/ext10k && /workspace/bench_io tar /workspace/bench10k.tar /workspace/ext10k",
            ),
            ("big20", "/workspace/bench_io big /workspace/big20.bin 20 1"),
        ]
        for name, code in steps:
            wait_unmount(lease_ms)
            d = exec_cmd(key, sid, code)
            res["steps"][name] = {
                "exec_ms": exec_ms(d),
                "exit": d.get("exit_code"),
                "stdout": d.get("stdout", "").strip(),
                "stderr": d.get("stderr", "").strip()[-300:],
                "error": d.get("error") or d.get("HTTP_ERROR"),
            }

        # Persistence: last command is cold after wait_unmount, so this also
        # proves the files survived an unmount/remount cycle.
        wait_unmount(lease_ms)
        d = exec_cmd(
            key,
            sid,
            "test -s /workspace/ext10k/arc010/f00050 && echo ws-ok; "
            "cat /home/agent/repro/h.txt; "
            "test -s /workspace/big20.bin && echo big-ok",
        )
        persist_stdout = d.get("stdout", "")
        res["checks"]["persistence"] = {
            "exec_ms": exec_ms(d),
            "stdout": persist_stdout.strip()[-300:],
            "exit": d.get("exit_code"),
            "ok": (
                "ws-ok" in persist_stdout
                and "home-check" in persist_stdout
                and "big-ok" in persist_stdout
            ),
        }

        wait_unmount(lease_ms)
        try:
            stats = get_json(f"{HUMAN}/stats")
            unmount = []
            for gw in stats.get("gateways", []):
                u = gw.get("unmount_stats", [])
                if isinstance(u, dict):
                    u = [u]
                unmount.extend(u)
            res["unmount_stats"] = unmount
        except Exception as e:
            res["unmount_stats"] = str(e)

        # Copy images for offline e2fsck before stopping the stack (which
        # removes the volume tree). Keep sparse copies to avoid disk blowup.
        verify = {}
        if is_img:
            verify_dir = os.path.join(work, "verify")
            os.makedirs(verify_dir, exist_ok=True)
            for img in ("workspace.img", "home.img"):
                src = os.path.join(vol, img)
                dst = os.path.join(verify_dir, f"{mode_name}-{img}")
                if os.path.exists(src):
                    cp = run(["cp", "--sparse=always", src, dst], check=False, timeout=120)
                    verify[img] = {"copied": cp.returncode == 0, "path": dst}
                else:
                    verify[img] = {"copied": False, "path": src}
        res["verify_images"] = verify

        out_dir = os.path.join(work, "results")
        os.makedirs(out_dir, exist_ok=True)
        out = os.path.join(out_dir, f"{mode_name}.json")
        print_mode_summary(res)
        if is_img:
            fsck = {}
            for img, info in verify.items():
                if info.get("copied"):
                    r = run(["e2fsck", "-fn", info["path"]], check=False, timeout=120)
                    fsck[img] = {"rc": r.returncode, "tail": r.stdout[-300:]}
                    try:
                        os.unlink(info["path"])
                    except OSError:
                        pass
                else:
                    fsck[img] = {"rc": None, "error": "image not found/copied"}
            res["e2fsck"] = fsck
            print(f"[{mode_name}] e2fsck: {json.dumps(fsck, sort_keys=True)}", flush=True)
        with open(out, "w") as f:
            json.dump(res, f, indent=2)
        print(f"[{mode_name}] saved {out}", flush=True)
        return res
    finally:
        if not keep_stack:
            stop_stack(env)


def print_mode_summary(res):
    m = res["mode"]
    print(f"== {m} summary ==", flush=True)
    print(f"  cold echo median: {res.get('cold_echo_median_ms')} ms samples={res.get('cold_echo_ms')}")
    ws = res["checks"]["warm_short_write"]
    print(f"  warm short write median: {ws['median_ms']} ms samples={ws['samples_ms']}")
    cs = res["checks"]["cold_short_write"]
    print(f"  cold short write: {cs['exec_ms']} ms out={cs['stdout']!r}")
    hf = res["checks"]["home_first_access"]
    print(f"  home first access: {hf['exec_ms']} ms out={hf['stdout']!r} exit={hf['exit']}")
    hw = res["checks"]["home_warm_read"]
    print(f"  home warm read: {hw['exec_ms']} ms out={hw['stdout']!r} exit={hw['exit']}")
    for name, s in res["steps"].items():
        first = (s["stdout"].splitlines() or [""])[0]
        print(f"  {name}: exec={s['exec_ms']} ms exit={s['exit']} {first[:120]}")
    p = res["checks"]["persistence"]
    print(f"  persistence: ok={p['ok']} exec={p['exec_ms']} ms out={p['stdout']!r}")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--modes",
        default="overlay-dir,overlay-img,overlay-rw-dir,overlay-rw-img",
        help="comma-separated modes: overlay-dir, overlay-img, overlay-rw-dir, overlay-rw-img (default all four)",
    )
    ap.add_argument(
        "--mode",
        default=None,
        help="single mode shortcut (same values as --modes)",
    )
    ap.add_argument(
        "--work",
        default=os.environ.get("SANDSWAP_REPRO_ROOT", "/var/tmp/sandswap-repro"),
        help="isolated working directory (default SANDSWAP_REPRO_ROOT or /var/tmp/sandswap-repro)",
    )
    ap.add_argument(
        "--lease-ms",
        type=int,
        default=200,
        help="gateway lease after last command before unmount (default 200 ms)",
    )
    ap.add_argument(
        "--keep-stack",
        action="store_true",
        help="do not stop the stack at the end (for manual inspection)",
    )
    args = ap.parse_args()
    modes = [args.mode] if args.mode else [x.strip() for x in args.modes.split(",") if x.strip()]
    valid = set(MODE_TABLE)
    for m in modes:
        if m not in valid:
            ap.error(f"unknown mode {m!r}; choose from {sorted(valid)}")
    if os.geteuid() != 0:
        print("run as root (sudo)", file=sys.stderr)
        sys.exit(1)
    work = os.path.abspath(args.work)
    os.makedirs(work, exist_ok=True)
    bench_bin, archive = build_artifacts(work)
    print(f"[repro] work dir: {work}", flush=True)
    print(
        "[repro] note: all timing numbers are measured under nested virtualization "
        "if the host itself is a VM; absolute times are slower than bare metal.",
        flush=True,
    )
    results = {}
    for m in modes:
        results[m] = run_mode(m, bench_bin, archive, work, args.lease_ms, args.keep_stack)
    out = os.path.join(work, "results-all.json")
    with open(out, "w") as f:
        json.dump(results, f, indent=2)
    print(f"[repro] all results saved to {out}", flush=True)


if __name__ == "__main__":
    main()
