# Workspace/home image reproduction

This directory contains a self-contained reproduction script for the
workspace/home ext4 image prototype. It starts an isolated throwaway Sandswap
stack, creates a SandFS, creates `workspace.img` and `home.img` by hand (the
provisioner integration is not part of the WIP), runs the checks and benchmark
steps, stops the stack, and writes JSON results.

## Requirements

- Run as root on a disposable test host with `/dev/kvm`. The e2e helpers stop
  active `sandswap-*` systemd units and container runtimes and wipe the
  isolated test root on stop. Do not run on a production node.
- Build the changed components first (the guest kernel and rootfs template are
  unchanged by the feature):

```bash
gh pr checkout 161
sudo bash build/build.sh vmm
sudo bash build/build.sh warden
sudo bash build/build.sh initramfs
bash build/build.sh check
```

`output/rootfs-template` and the other unchanged `output/` artifacts must
already exist (build them as described in the repository build docs on a fresh
machine).

## Run

```bash
sudo python3 bench/workspace-home-images/repro.py
```

This runs all four modes:

- `overlay-dir`: `overlay` with directory bind mounts (baseline)
- `overlay-img`: `overlay` with `workspace.img` and `home.img`
- `overlay-rw-dir`: `overlay-rw` with directory bind mounts (baseline)
- `overlay-rw-img`: `overlay-rw` with `workspace.img` and `home.img`

Run selected modes or change the work directory:

```bash
sudo python3 bench/workspace-home-images/repro.py --modes overlay-img,overlay-dir --work /var/tmp/sandswap-repro
```

The default work directory is `/var/tmp/sandswap-repro` (override with
`SANDSWAP_REPRO_ROOT`). Results are saved to:

- `<work>/results/<MODE>.json` for each mode
- `<work>/results-all.json` for the whole run
- `<work>/verify/` holds temporary image copies used by `e2fsck` (removed
  after the check)

## What is measured

All timings below should be read with the test environment in mind. If the
host itself is a VM (nested virtualization), CPU work and especially host disk
sync and filesystem mount are slower than on bare metal. Compare directory
mode and image mode measured in the same environment; absolute times are
pessimistic.

- **Cold `echo` command**: the previous lease expired and the sandbox was
  unmounted, so this command mounts its filesystem from scratch and runs
  `echo x`. It measures the fixed startup cost of one workspace image mount
  (home image is mounted lazily only when `/home/agent` is accessed).
- **Warm short write+read command**: with the sandbox already mounted, run
  `echo hi > /workspace/short.txt; cat /workspace/short.txt` ten times in a
  row. This is the normal quick-edit path.
- **Cold short write+read command**: let the sandbox unmount, then run the
  same short write+read once. This checks that a short command does not wait
  for a host disk sync; the dirty data is flushed when the sandbox unmounts.
- **Home first access / warm read**: write and read a file under
  `/home/agent`. In image mode the first access triggers the lazy `home.img`
  mount; the following read reuses the already-mounted home filesystem.
- **`single`**: one command runs 100 rounds of open/write 1 KiB/close/open
  read/read/close on the same file. The `PHASE=single ... avg_us` value is the
  per-round average; the outer `exec_ms` also includes any cold mount, shell
  startup, and loading the static test binary.
- **`create10k`**: create 100 directories with 100 files of 1 KiB each under
  `/workspace`, including basic metadata changes. Similar to unpacking a
  package tree or generating build output.
- **`pack10k`**: tar the 10k-file tree into an archive.
- **`read10k`, `stat10k`, `unlink10k`**: walk the same tree and read every
  file, collect metadata, or delete every file. Similar to scanning sources,
  checking timestamps, and cleaning generated output.
- **`extract10k`**: unpack a tar archive containing 10,000 small files into
  `/workspace`. This directly measures archive extraction with many files.
- **`big20`**: write a 20 MiB file and call `fsync` inside the command.
- **Persistence**: after an idle unmount, read a workspace file, a home file,
  and check `big20.bin` still exist. This proves files survive unmount/remount.
- **`e2fsck`**: copy the image files while the stack is idle and run
  `e2fsck -fn` (read-only check). `rc=0` means the ext4 filesystems are clean.
- **Unmount stats**: the JSON contains the gateway's recent `unmount_warden`
  timings; a full unmount failure would show up in `unmount_fail`.

Note that `exec_ms` for cold steps includes mounting the workspace image (and
for the home test, the lazy home mount on first access); it is not the latency
of a single file operation. For image mode, the script writes the images
manually with:

```text
truncate -s 256M ...
mkfs.ext4 -F -q -b 4096 -I 256 -O ^orphan_file,^resize_inode \
  -J size=4 -E lazy_itable_init=1,lazy_journal_init=0 -i 8192 ...
chown sandvmm:sandlot ... && chmod 0660 ...
```

The script removes the empty `workspace/` and `home/` directories after
creating the images, matching the prototype assumption that the image files
replace the volume directories when present.
