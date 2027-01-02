# SEP: SandFS block on virtio-fs

| Field | Value |
|---|---|
| Status | Proposed |
| Owners | Sandswap maintainers |
| Reviewers | TBD |
| Related | SandFS volume modes, bulk small-file I/O |

## 1. Summary

**A SandFS can keep `/workspace` and `/home/agent` as ext4 image files and mount them inside the guest, so bulk small-file work stays in the guest filesystem instead of paying one virtio-fs round trip per file.**

The two images (`workspace.img`, `home.img`) are ordinary sparse files inside the SandFS volume. The warden mounts them through guest loop devices; the host does not mount ext4, allocate loop devices, or change its filesystem data path. The virtio-fs share still carries only block I/O to the image files, while all `open/read/write/stat/unlink` traffic inside a command becomes local guest ext4/filesystem-cache work.

`workspace.img` is mounted on attach because every command starts in `/workspace`. `home.img` is mounted lazily on the first access to `/home/agent`, because most commands never touch it. Durability is enforced by ext4's journal and barrier: long commands flush before their response, short commands defer their small flush to the unmount barrier, and unmount always flushes before releasing ownership or detaching the loop devices.

## 2. Motivation

### 2.1 Problem

With plain directories exported by virtio-fs, every file operation in a bulk workload is a guest→host FUSE request. Extracting an archive, cloning a repository, installing npm/go dependencies, or creating/reading many small files multiplies that round-trip latency by the file count. On the nested test environment, 10k small files took seconds on virtio-fs, while the same workload on a guest ext4 filesystem took hundreds of milliseconds.

The cost is not the storage backend; it is the per-file virtio-fs round trip. Moving the filesystem cache and directory/inode operations into the guest removes that per-file cost.

### 2.2 What this solves

1. **Bulk compression/extraction and git clone/checkout latency.** Compressing or extracting an archive and cloning or checking out a repository create and inspect many small files. In directory mode, every path lookup, open, stat, write, and close is a separate request that crosses the VM boundary through virtio-fs, so the delay adds up with the number of files. With a guest ext4 image, the directory walk, inode operations, and page cache stay inside the guest; only disk blocks cross virtio-fs. The same 10k-file workload drops from seconds to hundreds of milliseconds (see §6), and git clone/checkout benefit from removing those per-file requests.
2. **Fewer files visible to and managed by the distributed storage backend.** Instead of showing tens of thousands of small files, directory entries, and per-file metadata updates to NFS/CephFS/other shared storage, a SandFS presents a small fixed set of image files (`workspace.img`, `home.img`). The storage backend only sees block reads, writes, and flushes on those few files instead of many per-file metadata requests. This lowers metadata load, directory operations, and inode pressure on the shared storage cluster.
3. **Simpler SandFS quota management.** Quota and space accounting can be applied to a small, bounded set of image files instead of walking or counting a large mutable file tree. The provisioner can size or cap the images, enforce quota/full behavior at the image level, and delete a SandFS by unlinking its image files in O(1) rather than recursively traversing many files. (Sparse images still require a policy for logical vs. physical quota accounting.)

### 2.3 Goals

1. Bulk small-file operations are significantly faster than directory-on-virtio-fs, without sacrificing correctness.
2. Cold and warm command latency remain low:
   - no host-side block device or ext4 mount;
   - only the workspace image is mounted eagerly;
   - home image mount is paid only when the agent uses `/home/agent`.
3. Persistence and recovery are preserved:
   - ext4 journal + barrier stay enabled;
   - data is flushed through FUSE to host fsync before ownership changes;
   - short source-file edits do not absorb a multi-millisecond host fsync into the command latency.
4. Cross-node migration needs no new mechanism: the images are ordinary files in the SandFS volume, moved/flushed by the existing unmount/ownership path.
5. Existing isolation is unchanged: one virtio-fs export alias, `allowed_dirs` filtering, guest mount hardening, process sweep, and ownership CAS/CONNECT-CLEAN remain the authority.

### 2.4 Non-Goals

- No host-side loop mount or host-side ext4 mount.
- No virtio-blk device/hotplug; images stay files opened through the existing virtio-fs share.
- No new double-mount claim/generation protocol; Sandswap's existing ownership/placement/mount gate is reused.
- No change to the guest kernel or filesystem type (ext4 is the supported persistent local filesystem).
- No replacement for the existing `overlay-rw` rootfs upper design; this feature is about the writable `/workspace` and `/home/agent` mounts.

## 3. User-visible contract

- A SandFS volume may contain `workspace.img` and/or `home.img`.
- When present:
  - `workspace.img` is mounted at `/workspace`;
  - `home.img` is mounted at `/home/agent`.
- When an image is absent, the existing volume-directory bind fallback is kept.
- File permissions, ownership, paths, and command environment (`HOME=/home/agent`, cwd `/workspace`) are unchanged.
- Data written through the images survives VM switches, unmount/remount, and migration, subject to the durability barrier below.
- `workspace` is retained across template swaps; home policy stays independent:
  - overlay: `keep` / `archive` / `reset` map to host-side operations on `home.img` (keep / rename / replace);
  - overlay-rw: every attach/swap resets `home.img` while `workspace.img` survives.
  Separate image files make those operations O(1) host-side file operations and avoid mounting an agent-writable ext4 image on the host.

## 4. Design

### 4.1 Storage layout

```text
<SandFS volume>/
  rootfs/          read-only overlay lower (overlay modes)
  workspace.img    sparse ext4 image -> guest /workspace
  home.img         sparse ext4 image -> guest /home/agent
  .template        template marker
  .sandfs-id       volume identity
```

Both images are regular sparse files with the volume's group ownership and mode (`sandvmm:sandlot`, `0660` in the current prototype), created with a minimal ext4 layout (`4K` blocks, journal enabled, lazy inode-table init). They are part of the volume payload, not a new storage object.

For overlay and overlay-rw, the volume root is outside the agent chroot, so the images are not visible to the agent. (Flat mode must keep them hidden/masked if it opts in.)

### 4.2 Guest mount path

For each image, the warden:

1. opens `/mnt/volumes/<alias>/<image>.img` through the existing virtio-fs share;
2. allocates a free guest loop device (`LOOP_CTL_GET_FREE`), configures it with `LOOP_CONFIGURE` (4 KiB block size, buffered I/O);
3. mounts ext4 with `MS_NOSUID | MS_NODEV | MS_NOATIME` and default journal/barrier options;
4. records the loop number and target path for flush/unmount.

The image is accessed only as a file by `sandvmm`; all filesystem metadata and page cache live in the guest kernel. A block write from ext4 becomes a virtio-fs write/flush on the image file, not a per-file FUSE operation.

### 4.3 Eager workspace, lazy home

Every exec changes directory into `/workspace`, so `workspace.img` is mounted eagerly as part of the cold attach.

Most commands never touch `/home/agent`. Mounting a second ext4 filesystem on every cold attach costs a fixed guest-kernel mount time even when no home file is used. The warden therefore pre-opens `home.img` at attach and places a direct **autofs** trigger on `/mnt/rootfs/home/agent`:

- warden's daemon process group owns the autofs trigger; agent execs call `setsid` and are in a different process group;
- the first agent lookup/open under `/home/agent` sends a missing-direct packet to a warden daemon thread;
- the daemon configures the loop and mounts the pre-opened `home.img` ext4 over the autofs mount, replies READY, and the kernel retries the access;
- subsequent accesses go directly to the ext4 mount (no autofs traffic);
- on mount failure the daemon replies FAIL; the agent sees an error and the unmount path still clears the autofs stack;
- if `home.img` is absent, the original directory-bind fallback is used.

This keeps workspace-only cold commands at one ext4 mount while home-using commands pay the home mount only when they actually need it.

### 4.4 Flush and durability policy

The durability chain is:

```text
guest write -> ext4 page cache/journal
            -> loop -> FUSE write/flush
            -> host fsync on image file -> shared storage
```

Rules:

- **Long commands** (measured child execution elapsed time ≥ 10 ms in the prototype) run `syncfs` on mounted image filesystems before the response leaves the warden. The flush time is included in `exec_duration_ns`; the following unmount starts from clean images.
- **Short commands** (< 10 ms, e.g. 1–2 ms source-file read/write) do not run `syncfs` in the command path. Their dirty pages are flushed by the explicit `syncfs` at unmount, which is the ownership/swap barrier. This avoids turning a 1–2 ms command into a 4–8 ms command because of a host fsync.
- **Unmount** syncs image filesystems explicitly only when deferred writes may exist (a short command skipped its inline flush, a file API write completed, or a background exec started since the last successful sync). Once a command-end sync has flushed everything and nothing else dirtied the images, unmount skips the redundant explicit syncfs. A syncfs failure fails the unmount (fail-closed) instead of silently handing an unflushed image to another node.
- **Crash safety** relies on ext4 journal + barrier. A guest/host crash before flush may lose recent short-command writes, but the filesystem remains journal-recoverable and consistent; `e2fsck` is clean after normal unmount.
- The virtiofsd passthrough skips only the loop-configure no-write fsync and the mount-time superblock-only checkpoint fsync for these internal image handles; every later fsync (including data/journal/umount) performs a real host fsync.

### 4.5 Unmount and migration

Unmount holds the existing mount gate and waits for in-flight execs/file ops. It then stops and joins the lazy-home daemon, syncs image filesystems, unmounts the home ext4/autofs stack (or autofs only if never triggered), unmounts the workspace ext4, and detaches all guest loop devices. The standard process sweep, mount hardening teardown, and workspace/rootfs unmount continue unchanged.

Migration requires no host-side state to move:

- `workspace.img` and `home.img` are normal volume files; the storage plane moves/replicates them with the SandFS volume.
- Before ownership changes, the existing unmount barrier flushes and detaches the images on the old node.
- The new node's VM opens the same image files through its own virtio-fs device and mounts fresh guest loop + ext4 filesystems.
- A crashed VM's guest loop devices disappear with the VM; host side has no loop/mount to clean up. Ext4 journal replay handles an interrupted flush.

### 4.6 Isolation and safety

- `allowed_dirs` still exports exactly one SandFS volume alias; the guest cannot open another tenant's image.
- Mounts stay `nosuid,nodev`; the agent still cannot mount or escape via seccomp/capability policy.
- Images are guest-writable data, but the host never parses them with ext4; `sandvmm` only performs file I/O on them.
- Autofs is a warden-internal trigger: the daemon only mounts the current generation's fixed `home.img` target; the agent cannot choose source or path.
- Home reset/archive/keep remain host-side file operations on `home.img`; workspace retention stays untouched.

## 5. Why this shape

- **Guest loop + ext4 instead of host expansion:** host mounting images (loop+ext4) and exporting directories through virtio-fs would restore per-file FUSE round trips and add host block-device/mount state, host attack surface on untrusted ext4, and migration fencing complexity. The guest path uses zero host block devices; only guest-local loop numbers.
- **Two images instead of one:** `/workspace` and `/home/agent` have independent lifecycle policies (workspace always kept; home keep/archive/reset, overlay-rw reset on every attach). Separate files make host-side reset/archive O(1) and avoid guest-side tree deletion on cold attach. Merging would require in-guest home reset/archive and weaken failure isolation.
- **Lazy home instead of two eager mounts:** ext4 mount itself has a fixed guest-kernel cost; workspace is required by every exec, home is not. Lazy mounting halves the image-added cold latency for workspace-only commands without changing semantics.

## 6. Measure of success (nested prototype, 1 vCPU)

All numbers in this section were measured under **nested virtualization**: the sandbox tinyVM was running inside another VM on a cloud host, with 1 vCPU and 512 MB RAM. Nested virtualization slows down CPU work and makes host disk sync and filesystem mount noticeably slower than bare metal. The absolute milliseconds are therefore higher than on a real machine; the useful comparison is directory mode versus image mode measured in the same setup. "Directory baseline" is the existing way: `/workspace` and `/home/agent` are directories exported through virtio-fs. "Image prototype" is this proposal: guest loop devices over `workspace.img` and `home.img`.

What each test item means:

- **Cold `echo` command**: the sandbox was unmounted after the previous command, so this run starts from scratch, mounts the image, and then runs a trivial shell command. It measures the fixed startup cost added by one image mount.
- **Cold workspace short write**: the same cold start, then a command writes and reads a small file in `/workspace`. It checks that a short source-file write does not wait for a host disk sync.
- **Warm source write+read command**: the sandbox is already mounted; a command writes and reads a small file in `/workspace`. This is the normal quick-edit case while an agent is active.
- **10k small-file create**: create 100 directories with 100 files of 1 KB each under `/workspace`, including basic metadata changes (permissions, timestamps). This is the "many small files appear" case, close to unpacking a package tree or generating build output.
- **10k tar extract**: unpack a tar archive containing 10,000 small files into `/workspace`. This directly measures archive extraction, where every file used to cross virtio-fs separately.
- **10k read / stat / unlink**: walk the same 10,000-file tree and either read every file, collect its metadata (`stat`), or delete every file. These cover common follow-up work such as scanning source files, build tools checking timestamps, and cleaning up generated files.

| Test item | Directory baseline | Image prototype |
|---|---:|---:|
| Cold `echo` command | ~5.6 ms | **~8.0 ms** (+2.4 ms, one eager image mount) |
| Cold workspace short write | — | ~8.5 ms |
| Warm source write+read command | ~5.0 ms | **~4.0 ms** |
| 10k small-file create | ~4.7–4.9 s | **~0.55–0.58 s** |
| 10k tar extract | ~9.2–9.3 s | **~0.74–0.82 s** |
| 10k read / stat / unlink | ~3.9–4.2 s / 0.7 s / 2.1 s | **~0.98 s / 0.09 s / 0.15 s** |

## 7. Implementation scope and open work

The current prototype implements the guest warden and virtiofsd pieces: image loop/ext4 mount, lazy home autofs daemon, flush policy, unmount teardown, and fallback directories. Before production:

- provisioner creates/seeds `workspace.img` and `home.img` per volume/mode, with the chosen mkfs recipe and size/quota policy;
- template swap/attach maps home `keep`/`archive`/`reset` and overlay-rw reset to `home.img` operations, while leaving `workspace.img` untouched;
- volume delete/cleanup and save-template/freeze exclude or handle images correctly;
- flat-mode visibility and migration/ownership integration tests;
- full e2e/root-gated suites and bare-metal latency validation.
