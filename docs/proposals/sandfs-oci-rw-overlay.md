---
title: "RFC: SandFS Standard OCI Images & Full-Rootfs Writable CoW OverlayFS (overlay-rw)"
nav_exclude: true
search_exclude: true
---

# RFC: SandFS Standard OCI Images & Full-Rootfs Writable CoW OverlayFS (`overlay-rw`)

> **Language:** **English** | [中文](sandfs-oci-rw-overlay.zh-CN.md)

| Field | Value |
|---|---|
| **Status** | Proposed (Prototype Implemented & Verified on Real KVM) |
| **Target Mode** | `mode = "overlay-rw"` (coexists cleanly with existing read-only `overlay`) |
| **Baseline** | `main` (`v0.1.3-alpha`) |
| **Affected Components** | `vmm/virtiofsd`, `vmm/virtio-devices`, `vmm/vmm`, `warden`, `sandlot`, `gateway`, `sandctl`, `e2e` |

---

## 1. Problem Statement & Design Goals

### 1.1 Background & Core Pain Points

Today, SandFS's [overlay mode](../how-it-works/sandfs.md) builds a **host-kernel read-only OverlayFS** combined with writable bind-mount paths:

- Image layers are merged via host `mount -t overlay -o ro,lowerdir=...` and exposed read-only as the guest rootfs;
- Only `/workspace`, `/home/agent`, and local tmpfs `/tmp` are writable; system paths (`/etc`, `/usr`, `/var`, `/lib`, `/opt`, etc.) are strictly read-only.

For general-purpose AI coding and DevOps agent sandboxes, this model hits four major limitations:

1. **Standard OS package managers and system-level installs fail**: Agents routinely need `apt-get install`, `yum`/`dnf`, `apk add`, `dpkg`, `/etc` configuration edits, `/var/lib` state updates, or `/usr/local` installs — all of which fail with `EROFS` on a read-only rootfs.
2. **POSIX ownership and permission mismatch under 0-capability `sandvmm`**: `sandvmm` runs with a zero-capability unprivileged service identity (`uid=987`, `CapEff=0`). Operations such as `apt` dropping privileges to `_apt`, `dpkg`/`tar` restoring file ownership (`chown`), or creating restricted files (`chmod 0400`/`0500`) either fail with `EPERM` or risk creating host-side `EACCES` orphan files during volume teardown.
3. **Host `mount(2)` conflicts with shared/distributed storage**: Host-kernel writable OverlayFS requires `upperdir`/`workdir` on a local filesystem supporting `d_type`, xattrs, and overlay-specific semantics. It fails or degrades on NFSv3, JuiceFS, and cloud NAS volumes, and per-node host mounts violate Sandswap's stateless compute-node migration model.
4. **Zero-copy multi-instance sharing & incremental templates**: Multiple sandboxes launched from the same standard OCI image (e.g., `ubuntu:24.04`, `python:3.12-slim`) must share immutable base layers with zero copy and KB-scale initial per-instance storage, and `SaveAsTemplate` should export only the instance delta layer stacked onto its base layers rather than copying the full rootfs.

### 1.2 Design Goals & Non-Goals

**Goals:**
1. **Standard OCI images with full-rootfs read/write**: Import/pull standard multi-layer `linux/amd64` OCI images and expose a full writable `/` inside the guest so `apt`, `dpkg`, `yum`, `apk`, and `tar --same-owner` run unmodified.
2. **Zero-copy base sharing & incremental delta snapshots**: Share read-only base layers across all instances with KB-level initial per-instance footprint; `SaveAsTemplate` exports only the instance's `upper/` delta stacked on top of its parent layers.
3. **Zero host `mount(2)` and shared-storage compatibility**: Avoid host-kernel `mount -t overlay` and avoid host filesystem xattrs completely, ensuring native compatibility with ext4, XFS, NFSv3, and JuiceFS.
4. **Preserve Sandswap's latency and security lifelines**: Zero guest kernel changes, zero capability expansion on `sandvmm`, zero warm-exec latency regression, and identical cross-tenant tinyVM reuse isolation.

**Non-Goals:**
- Do **not** enable `CONFIG_OVERLAY_FS` in the pinned guest kernel (`ch-release-v7.2.8`);
- Do **not** allow guest `mknod(2)` of new block/character device nodes (keep `CAP_MKNOD` stripped and `sandvmm` at 0 capabilities);
- Do **not** implement persistent arbitrary user xattrs or full POSIX ACLs in v1 (see Section 7.2 for trade-offs).

### 1.3 Architectural Hard Constraints

| Dimension | Hard Invariant |
|---|---|
| **Latency Lifelines** | Warm exec latency matches read-only `overlay`; cold tenant swap remains single-digit milliseconds without device hotplug or VM reboot |
| **Cross-Tenant Reuse Safety** | A single warm tinyVM safely switches between read-only `overlay` and `overlay-rw` tenants; tenant switch revokes all prior FUSE inodes/handles and preserves the reference-count tripwire |
| **Least Privilege & Seccomp** | `sandvmm` stays `uid=987` with `CapEff=0000000000000000`; all `vfs-rootfs*` worker threads remain `Seccomp=2`; no seccomp allow-list widening (never call `pread64`, `pwrite64`, `readlink`, `canonicalize`, or `seteffuid`) |
| **Pinned Guest Kernel** | Unchanged pinned guest kernel (`CONFIG_OVERLAY_FS=n`, `CONFIG_USER_NS=n`) |
| **Protocol Compatibility** | Backward-compatible with existing `sandlot ↔ sandvmm` raw frame protocol v1 and `sandlot ↔ warden` vsock protocol v1 |

---

## 2. Overall Technical Design

### 2.1 Core Architecture

This proposal embeds a **native Rust userspace CoW OverlayFS backend (`OverlayFsBackend`) and a pure-file Virtual POSIX Metadata Store (`VStatStore`)** directly inside `vmm/virtiofsd`:

1. **Native CoW `OverlayFsBackend` in `virtiofsd`**: Merges per-instance `upper/` over `N` read-only `lower_dirs[0..N]` directly in the FUSE server, natively handling multi-layer lookups, OCI whiteouts (`.wh.<name>`) and opaque directories (`.wh..wh..opq`), atomic `work/` copy-up via `SYS_copy_file_range` + `renameat`, cross-layer hardlinks, O(1) cross-layer directory renames (Origin Redirect), and byte-level write quotas (`ENOSPC`).
2. **`SandswapFs` dynamic FUSE router**: The single permanent virtio-fs device (`tag = "sandswap"`) wraps the existing `PassthroughFs` (serving read-only `overlay` with zero overhead) alongside a hot-swappable `Option<Arc<OverlayFsBackend>>`. Switching tenants uses a new raw control op `OP_SET_FS_OVERLAY` with zero device hotplug or VM restart.
3. **Pure-file `VStatStore`**: Decouples guest-visible POSIX metadata (arbitrary `uid`/`gid`/`mode`/SUID/SGID/sticky) from host-side file permissions (uniformly owned by `sandvmm:sandswap` with `0660`/`2770`). Persisted via read-only `.layer.vstat`, compacted `meta/vstat.snap`, and CRC32-protected `meta/vstat.wal` — requiring neither `CAP_CHOWN` nor host xattrs.
4. **Zero host `mount(2)`**: `sandlot` never calls `mount(2)`/`umount(2)` on the host for `overlay-rw` volumes. It resolves the template layer paths, sends `OP_SET_FS_OVERLAY` to `sandvmm`, and instructs `warden` to perform a single `MS_BIND | MS_NOSUID | MS_NODEV` mount of `/mnt/volumes/<alias>` as `/mnt/rootfs`.

### 2.2 Architecture Overview

```mermaid
flowchart TD
    subgraph ControlPlane["Control Plane (Go)"]
        GW["Gateway (HTTP / gRPC)"]
        SL_PROV["Sandlot Prov (Template / Volume)"]
        SL_EXEC["Sandlot Exec (VM Pool / Mount)"]
        GW --> SL_PROV
        GW --> SL_EXEC
    end

    subgraph Storage["Local or Shared Storage (Zero Host mount(2))"]
        TPL["TemplatesDir/layers/\n- sha256-xxx/ (+ .layer.vstat)\n- local-rw-xxx/ (+ .layer.vstat)"]
        REFS["TemplatesDir/refs/\n- ubuntu_24.04.overlay-rw.json"]
        VOL["VolRoot/sandfs-xxx/\n- upper/ (instance RW layer)\n- work/  (atomic copy-up staging)\n- meta/  (vstat.snap + vstat.wal)\n- .template"]
    end

    subgraph VMM["sandvmm (Rust, uid=987, CapEff=0, Seccomp=2)"]
        RAW["Raw UDS Server\nOP_SET_FS_OVERLAY (op=2)\nPath Fence: --sandswap-allowed-root"]
        ROUTER["SandswapFs Dynamic Router\n(Bit 62 Inode / Handle Namespace Split)"]
        PT["PassthroughFs\n(Existing Read-Only overlay)"]
        OVL["OverlayFsBackend\n(CoW / Whiteout / Redirect / Quota)"]
        VSTAT["VStatStore\n(.layer.vstat + snap + CRC32 WAL)"]
        RAW -->|"prepare_overlay / install_overlay"| ROUTER
        ROUTER -->|"ino < 2^62"| PT
        ROUTER -->|"ino >= 2^62"| OVL
        OVL <--> VSTAT
    end

    subgraph Guest["KVM tinyVM (Pinned Kernel, CONFIG_OVERLAY_FS=n)"]
        WARDEN["Warden PID 1\nSingle bind-mount (MS_NOSUID|MS_NODEV)\n/dev/{null,zero,...} 0666"]
        AGENT["Agent Process (apt / dpkg / tar / shell)\nFull-Rootfs Read/Write"]
        WARDEN --> AGENT
    end

    SL_PROV --> TPL
    SL_PROV --> REFS
    SL_PROV --> VOL
    SL_EXEC -->|"OP_SET_FS_OVERLAY (UDS)"| RAW
    SL_EXEC -->|"Mount(mode=overlay-rw, alias) (vsock)"| WARDEN
    OVL -->|"O_RDONLY | O_NOFOLLOW"| TPL
    OVL -->|"O_RDWR | O_NOFOLLOW"| VOL
    AGENT <-->|"virtio-fs (FUSE)"| ROUTER
```

### 2.3 On-Disk Storage Layout

#### Template Store (`<TemplatesDir>`)
```text
<TemplatesDir>/
├── layers/
│   ├── sha256-<digest16>/          # Content-addressed immutable OCI layer (shared zero-copy)
│   │   ├── .layer.vstat            # VSTL\x01 binary metadata (original tar uid/gid/mode/rdev)
│   │   ├── etc/ ...
│   │   └── usr/ ...
│   └── local-rw-<name>-<ver>/      # Incremental delta layer produced by SaveAsTemplate
│       ├── .layer.vstat
│       └── ...                     # Pure OCI .wh.<name> / .wh..wh..opq whiteouts
└── refs/
    └── <name>_<ver>.overlay-rw.json
```

Example ref file (`layers` stored **bottom-to-top** per OCI convention; `sandlot` reverses to top-to-bottom when invoking `OP_SET_FS_OVERLAY`):
```json
{
  "name": "ubuntu-jq",
  "version": "v1",
  "mode": "overlay-rw",
  "layers": [
    "sha256-245c91b0e5fdf53496508e0512203aedfb2d8e88a84e17c78745832cfec9fa71",
    "local-rw-ubuntu-jq-v1"
  ]
}
```

#### Per-Instance Volume (`<VolRoot>/<vol>/`)
```text
<VolRoot>/<derived-vol-name>/
├── upper/          # Instance-exclusive writable layer (starts empty, ~4 KB; host 0660 / 2770)
├── work/           # Atomic copy-up staging dir (cleaned automatically on backend open)
├── meta/
│   ├── vstat.snap  # VSTS\x01 compacted metadata snapshot (atomically replaced on compact/revoke)
│   └── vstat.wal   # CRC32-framed append-only WAL (set / delete / rename / clear_prefix)
├── .template       # Bound template reference (e.g., ubuntu:24.04)
└── .sandfs-id      # Host control-plane volume stamp (hidden from guest)
```

### 2.4 End-to-End Lifecycle Sequence

```mermaid
sequenceDiagram
    autonumber
    participant User as Client / CLI
    participant GW as Gateway
    participant SL as Sandlot (Prov / Exec)
    participant VMM as sandvmm (SandswapFs)
    participant W as Warden (Guest PID 1)

    Note over User,SL: Stage 1: Multi-Layer OCI Import & Instant Provisioning
    User->>SL: template-tool import --multilayer / PullTemplate
    SL->>SL: Extract layers to layers/sha256-* + emit .layer.vstat + write refs/*.overlay-rw.json
    User->>GW: POST /human/sandfs (template=ubuntu:24.04, mode=overlay-rw)
    GW->>SL: CreateVolume(overlay-rw)
    SL->>SL: Create upper/ work/ meta/ + .template (~2.4 ms, 24 KB)

    Note over User,W: Stage 2: Cold Mount & Execution (Zero Hotplug)
    User->>GW: POST /agent/execute (apt-get install jq)
    GW->>SL: Assign & Execute
    SL->>SL: ResolveOverlayRwLayers (reverse to top->bottom, zero host mount)
    SL->>VMM: OP_SET_FS_OVERLAY(vol_dir, alias, quota, lower_dirs[])
    VMM->>VMM: Enforce --sandswap-allowed-root & tripwire, open .layer.vstat + snap/wal
    VMM-->>SL: OK (status=0)
    SL->>W: Mount(mode=overlay-rw, alias)
    W->>W: Single bind-mount /mnt/volumes/<alias> -> /mnt/rootfs (MS_NOSUID|MS_NODEV)
    W->>W: ensure_skeleton_dir + /dev/* fchmodat(0666), execute command
    W-->>GW: stdout / exit_code

    Note over User,W: Stage 3: Cross-Tenant Switch & Persistence
    SL->>W: Unmount (/mnt/rootfs unmount + cache drop)
    SL->>VMM: OP_SET_FS(empty) or next tenant OP_SET_FS_OVERLAY
    VMM->>VMM: revoke_agent_state(): compact vstat.snap, truncate WAL, revoke inodes/handles

    Note over User,SL: Stage 4: Incremental Delta SaveAsTemplate
    User->>GW: POST /human/sandfs/{id}/save-template (ubuntu-jq:v1)
    GW->>SL: SaveAsTemplate (after freeze)
    SL->>SL: Copy upper/, materialize Origin Redirects to pure OCI whiteouts, emit .layer.vstat
    SL->>SL: Write refs/ubuntu-jq_v1.overlay-rw.json (layers=[base..., delta])
```

---

## 3. Detailed Implementation of Key Technical Mechanisms

### 3.1 `SandswapFs` Dynamic Router & `OP_SET_FS_OVERLAY` Wire Protocol

1. **Collision-free Bit-62 namespace partitioning**: `SandswapFs` (`vmm/virtiofsd/src/overlay/router.rs`) separates `PassthroughFs` and `OverlayFsBackend` IDs via bit 62:
   - `OVL_INODE_BASE = 1u64 << 62`, `OVL_ROOT_INODE = OVL_INODE_BASE | 2`;
   - `OVL_HANDLE_BASE = 1u64 << 62`;
   - Every FUSE op dispatches in O(1) via `ino >= OVL_INODE_BASE` / `fh >= OVL_HANDLE_BASE`. At `ROOT_ID`, `lookup("<alias>")` returns `OVL_ROOT_INODE` whenever an overlay backend is active.
2. **Binary control frame `OP_SET_FS_OVERLAY` (`op = 2`, protocol v1)**:
   Reuses the persistent `sandlot ↔ sandvmm` raw UDS frame connection (`vmm/vmm/src/raw_parse.rs`, `sandlot/vmm/raw_client.go`):
   ```text
   Frame Header (8B): [u8 version=1][u8 op=2][u16 flags=0][u32 body_len (BE)]
   Frame Body:
     [u8  tag_len][tag]
     [u8  id_len][id]
     [u16 volume_dir_len][volume_dir]
     [u8  alias_len][alias]
     [u64 quota_bytes (BE)]
     [u16 n_lowers (1..=64)]
     repeated n_lowers: [u16 lower_path_len][lower_path]
   ```
3. **Two-phase atomic activation**: `Server::update_filter_with_overlay_cancellable()` prepares the `OverlayFsBackend` (opening fds and loading `VStatStore`) outside the lock, then atomically verifies the reference-count tripwire and swaps the active backend under `root_lookup_lock`. `SerializableFileSystem` methods delegate cleanly to preserve VM snapshot compatibility.

### 3.2 Multi-Layer Merged Lookup, OCI Whiteouts & Deterministic Inodes

- **Three-state `InodeOrigin` (`vmm/virtiofsd/src/overlay/mod.rs`)**:
  - `UpperFile { rel_path }`: non-directory residing in `upper/`;
  - `LowerFile { layer_idx, rel_path }`: read-only non-directory residing in `lower_dirs[layer_idx]`;
  - `MergedDir { rel_path, in_upper, opaque, lower_path, lower_start, lower_end }`: directory view merged across `upper/` and `lower_dirs[lower_start..lower_end)`.
- **OCI whiteout & opaque semantics**:
  - Unlinking/removing a lower-backed entry writes a zero-byte `.wh.<name>` marker in `upper/`;
  - `mkdir` over a whiteout or shadowed lower directory removes `.wh.<name>` and creates `.wh..wh..opq`, hiding all lower layers beneath;
  - `.wh.*`, `.sandswap.*`, and `.layer.vstat` are unconditionally hidden from `lookup`/`readdir` and rejected on mutating ops.
- **Deterministic `st_ino` & `st_dev`**:
  - Constant virtual `st_dev = 0x5353_0001` prevents spurious `EXDEV` across layers;
  - `compute_st_ino(layer_tag, host_ino)` applies SplitMix64 mixing masked into `[1024, 2^61 - 1]`, guaranteeing identical `d_ino` (`readdir`) and `st_ino` (`lookup`/`getattr`), and preserving both FUSE `nodeid` and `st_ino` across copy-up.

### 3.3 Atomic CoW Copy-Up & Cross-Layer Hardlinks

Any write-open (`O_WRONLY`/`O_RDWR`/`O_TRUNC`), mutating `setattr`, `link`, or non-dir `rename` on a `LowerFile` calls `ensure_upper()`:

1. **Per-inode serialization**: Acquires `node.copy_up_mu` so concurrent writers never race;
2. **`work/` staging & `O_TRUNC` fast path**:
   - Creates `work/cu_<ino>_<seq>` (`0660`);
   - If `O_TRUNC` (`truncate_zero=true`), skips copying file contents entirely (O(1));
   - Otherwise reserves `quota_bytes`, copies data via **`libc::syscall(libc::SYS_copy_file_range, ...)`** (automatically falling back to a 64 KB `read`/`write` loop on `EXDEV`/`ENOSYS`), and preserves timestamps via `futimens`;
   - **Static-PIE glibc pitfall**: Under `+crt-static` static glibc builds of `sandvmm`, the `libc::copy_file_range` wrapper resolves through a weak GOT slot (`0x0`), causing `SIGSEGV` at runtime. Invoking raw `libc::syscall(libc::SYS_copy_file_range, ...)` completely eliminates this issue while remaining inside the existing seccomp filter;
3. **Atomic commit**: Removes any `.wh.<name>` in `upper/`, atomically moves the staged file into `upper/` via `renameat`, snapshots original lower `VStat` into `upper_meta`, and updates `InodeState` in place while keeping `nodeid` and `st_ino` intact;
4. **Cross-layer hardlinks (`link`)**: Calls `ensure_upper()` on the source file first, executes host `linkat` inside `upper/`, increments `refcount` on the existing `OverlayInode`, and binds the new path to the same FUSE `nodeid` so both links share an identical `st_ino`.

### 3.4 Virtual POSIX Metadata Store (`VStatStore`)

To support full POSIX ownership/mode semantics under 0-cap `sandvmm` without relying on host xattrs, `VStatStore` (`vmm/virtiofsd/src/overlay/vstat.rs`) stores metadata in plain files:

- **3-tier precedence**: `upper_meta` (mutable per-instance overrides) → `lower_meta[layer_idx]` (read-only `.layer.vstat`) → default (`uid=0, gid=0`, normalized perms).
- **Uniform host permissions**: Host files in `upper/` are always owned by `sandvmm:sandswap` with `0660` (files) and `2770` (dirs). Guest `chmod 0400`, `chown 1000:1000`, and `chmod 4755` only mutate `VStatStore`, eliminating host SUID bits and `EACCES` cleanup orphans.
- **Compact little-endian binary formats** (zero external serialization crates):

| File | Purpose | Wire Format |
|---|---|---|
| `<layer>/.layer.vstat` | Immutable OCI layer metadata emitted at import/save | `Magic "VSTL\x01"` + repeated `[u32 path_len][path][u32 uid][u32 gid][u32 mode][u32 rdev]` (`0xFFFFFFFF` = unset) |
| `<vol>/meta/vstat.snap` | Compacted instance snapshot (at `4 MiB` WAL threshold or on revoke; `.tmp` + atomic `renameat`) | `Magic "VSTS\x01"` + `[u32 count]` + repeated `VStatEntry` (bitmask `flags` for `uid/gid/mode/rdev/redirect/opaque`) |
| `<vol>/meta/vstat.wal` | Append-only mutation log (buffered writes; truncated/corrupt crash tails safely ignored) | Repeated `[u32 payload_len][u32 crc32_ieee][u8 op(SET/DELETE/RENAME/CLEAR_PREFIX)][payload]` |

### 3.5 O(1) Cross-Layer Directory Rename (Origin Redirect)

Package managers (`dpkg`, `apt`) and build tools frequently rename lower-backed directories containing hundreds of files. To avoid $O(\text{subtree})$ recursive copy-up:

1. Moving a lower-backed directory `old_logical → new_logical` creates/moves only the directory entry in `upper/`, writes `.wh.<old_name>` in the old parent, and places `.wh..wh..opq` in `upper/<new_logical>`;
2. `VStatStore` records `opaque = true, redirect = Some(src_lower_path)` on `new_logical` and updates the resident `MergedDir.lower_path = src_lower_path`, so child lookups merge `upper/<new_logical>` with `lower/<src_lower_path>` in O(1);
3. During `SaveAsTemplate`, `LoadVolumeVStatWithRedirects()` (`sandlot/provision/template/vstat.go`, `manager.go`) materializes any active redirects into standard OCI directories and whiteouts so exported delta layers remain pure OCI and self-contained.

### 3.6 Write Quota Enforcement & Synthetic `statfs`

- Controlled via `SANDSWAP_OVERLAY_QUOTA_BYTES` (passed in `OP_SET_FS_OVERLAY.quota_bytes`);
- Initializes `used_bytes` by scanning deduplicated `upper/` sizes at open, then tracks `write`, `fallocate`, `copyfilerange`, `ftruncate`, and copy-up atomically via `reserve_quota` / `release_quota`, returning `ENOSPC` when exceeded;
- `statfs()` reports quota blocks when configured, or a synthetic 1 TiB capacity when unlimited — preventing host disk utilization side-channel leaks.

### 3.7 Multi-Layer OCI Import, Incremental Delta `SaveAsTemplate` & Delete Gate

- **Multi-layer import**: `template-tool import --multilayer` and `PullTemplate` unpack OCI layers individually, preserve whiteouts/opaques, and emit `.layer.vstat` per layer;
- **Incremental `SaveAsTemplate`**: Copies only `upper/` (skipping base-layer duplication and redundant skeleton injection), materializes redirects, writes delta `.layer.vstat`, and creates `refs/<name>_<ver>.overlay-rw.json` stacking the delta on top of parent layers;
- **In-use template protection**: `DeleteTemplate` scans active `overlay-rw` volumes and rejects deletion with HTTP `409 TEMPLATE_IN_USE` while referenced.

### 3.8 `warden` Mount Adaptation & `/dev/*` Permission Fix

- **Single root bind-mount (`warden/src/mount/workspace.rs`)**: `mode == "overlay-rw"` performs one `MS_BIND | MS_NOSUID | MS_NODEV` mount from `/mnt/volumes/<alias>` to `/mnt/rootfs` and ensures skeleton directories (`/dev`, `/proc`, `/sys`, `/tmp`, `/run`, `/workspace`, `/home/agent`) with explicit `fchmodat` so `/tmp` keeps `01777`;
- **`/dev/*` umask fix (`warden/src/mount/hardening.rs`)**: Previously `setup_minimal_dev` called `mknod` under `umask 022`, leaving `/dev/null` at `0644` and breaking unprivileged guest users (such as `_apt` redirecting `gpgv` output to `/dev/null`). Explicitly calling `fchmodat(0666)` on `/dev/{null,zero,full,urandom,random,tty}` resolves this cleanly.

### 3.9 Metadata Hot-Path Performance Optimizations

Initial KVM profiling (`strace -c` on `vfs-rootfs` worker threads during warm `ls -lR /usr/lib /usr/share`) revealed `14,834` FUSE requests on `overlay-rw` — dominated by ~7,400 redundant `statx("/")` calls and 1,090 `getdents64` calls. Four targeted optimizations resolved the gap:

1. **Cacheable `getattr(OVL_ROOT_INODE)`**: Keep `Duration::ZERO` on `lookup_root()` (preserving cross-generation alias revalidation), while returning `self.attr_timeout` in `getattr()` (matching `PassthroughFs::getattr`), eliminating `FUSE_GETATTR("/")` on every absolute path walk;
2. **`CachePolicy` timeout alignment**: Derive `entry_timeout` / `attr_timeout` inside `SandswapFs::new()` identically to `PassthroughFs::new()` (`86400s` for `Never`/`Always`/`Metadata`, `1s` for `Auto`, `0s` for `None`);
3. **Directory caching & zero-copy `OverlayDirIter`**: Advertise `OpenOptions::KEEP_CACHE | OpenOptions::CACHE_DIR` in `opendir()` under caching policies (Linux FUSE automatically invalidates cached directory pages on local guest mutations), and share directory snapshots via `Arc<Vec<DirSnapshotEntry>>` to eliminate $O(N^2)$ per-chunk `CString` cloning in `readdir()`;
4. **`parent_node.path_fd` reuse & lazy whiteout probes**: Reuse the parent inode's already-open `path_fd` in `resolve_child_with_fd()` and `build_merged_dirents()` (avoiding per-lookup root-to-parent `open_rel_at` path walks), attempt `openat(name)` first, and probe `.wh.<name>` / `.wh..wh..opq` only on `ENOENT` when deeper layers exist.

---

## 4. Security Model & Isolation Boundaries

| Security Domain | Mechanism & Verified Invariant |
|---|---|
| **Zero-Capability Process & Seccomp** | `sandvmm` runs as `uid=987`, `CapEff=0000000000000000`; all `vfs-rootfs*` threads enforce `Seccomp=2`. No new syscalls added to `virtio_fs_thread_rules`; `security/seccomp-syscall-census.sh` passes unchanged (`universe=385, denied=82, allow-decided=303`). |
| **VMM Path Containment** | `sandlot` passes `--sandswap-allowed-root <TemplatesDir>/layers` to `sandvmm`, explicitly **excluding `refs/` and arbitrary host paths**. `OP_SET_FS_OVERLAY` validates every lower path against allowed roots, rejects `.`/`..`, and opens directories with `O_NOFOLLOW`. |
| **Cross-Tenant VM Reuse Isolation** | `agent_reference_count()` aggregates open handles and unforgotten inodes across both `PassthroughFs` and `OverlayFsBackend`. `revoke_agent_state()` atomically flips `revoked=true` (returning `ESTALE` to any stray call), compacts `VStatStore`, and drops all inodes/handles. `lookup_root()` always returns zero entry/attr timeout. |
| **Dual-Layer SUID Neutrality & Device Ban** | Host `upper/` files remain `0660` (zero host SUID bits) even after guest `chmod 4755`; guest side adds `PR_SET_NO_NEW_PRIVS` + `MS_NOSUID \| MS_NODEV`. `mknod()` rejects `S_IFCHR`/`S_IFBLK` with `EPERM`. |
| **Share-Root Escape Defense** | `e2e/share-root-gate.sh` (24/24) verifies sibling volumes remain unreachable and `vm.add-fs`/`vm.add-net` remain disabled (404). |

---

## 5. Functional & Regression Verification Results

All tests were executed on a real KVM host (`x86_64`, Linux `6.8.0`, `kvm_intel`, non-root service split `sandprov=983 / sandlot=985 / sandserv=986 / sandvmm=987`, Seccomp enabled).

### 5.1 Unit Tests & Static Checks

| Suite | Result | Key Coverage |
|---|---|---|
| Rust `virtiofsd` | **106 / 106 passed** | Multi-layer lookup, whiteouts/opaque, copy-up, Origin Redirect persistence, virtual `chown`/`chmod`, quota `ENOSPC`, share-root gate |
| Rust `virtio-devices` | **22 / 22 passed** | `SandswapFs` activation, atomic cancel rollback, snapshot serialization |
| Rust `vmm` | **88 / 88 passed** | `OP_SET_FS_OVERLAY` binary parsing, length bounds, `--sandswap-allowed-root` fence |
| Rust `warden` | **343 / 343 passed** | Mount modes (including 24 root-gated mount tests), `/dev/*` permissions, seccomp rules |
| Go (`common` / `sandlot` / `gateway` / `sandctl`) | **100% passed** | `.layer.vstat` codec, multi-layer import, incremental `SaveAsTemplate`, control-plane routing & delete protection |
| `security/seccomp-syscall-census.sh` | **Passed** | Zero syscall drift (`universe=385, denied=82, allow-decided=303`) |

### 5.2 New `overlay-rw` E2E Suite (`e2e/oci-rw-overlay.sh`): **42 / 42 Passed**

| Phase | Verification Scope | Observed Result |
|---|---|---|
| **1. Multi-layer OCI Import** | `template-tool import --multilayer` on standard `ubuntu:24.04` OCI archive | Emitted `ubuntu_24.04.overlay-rw.json` + `.layer.vstat` |
| **2. Zero-Copy Sharing & Zero Host Mounts** | Create SandFS A & B from `ubuntu:24.04`, inspect `/proc/mounts` | `base=85,796 KB`, `upperA=4 KB`, `upperB=4 KB`; **0** host `overlay` mounts |
| **3. Real Package Manager** | Run `apt-get update && apt-get install -y jq` + invoke `jq` inside SandFS A | Passed (`dpkg`, `_apt`, `ldconfig` all succeeded) |
| **4. POSIX Overlay Torture (6 checks)** | (1) CoW edit on non-empty `/etc/profile` & `/etc/hosts`; (2) whiteout delete `/etc/issue` (`.wh.issue`); (3) delete + recreate opaque dir `/usr/share/doc/base-files` (`.wh..wh..opq`); (4) O(1) Origin Redirect rename `mv /usr/share/tabset /usr/share/tabset_moved`; (5) cross-layer hardlink `ln /etc/passwd /var/tmp/passwd_hl` (identical `st_ino`); (6) virtual `chown 1000:1000` + `chmod 0400` | **6 / 6 passed** |
| **5. Cross-Instance Isolation** | Switch single-VM pool (`small:1`) to SandFS B | Zero leakage of `jq`, edits, whiteouts, redirects, or `VStat`; host base layer untouched |
| **6. Swap-Out & Cold Remount Persistence** | Switch B → A forcing full unmount + cold remount | `jq`, edits, whiteouts, opaque dir, renamed dir, and `VStat (1000:1000 0400)` fully preserved |
| **7. Incremental Delta `SaveAsTemplate`** | Save SandFS A as 2-layer `ubuntu-jq:v1` and boot child SandFS C | C inherited `jq`, whiteouts, materialized redirects, `VStat`, and performed further multi-layer CoW writes & deletes |
| **8. Host Security & Cleanup Audit** | Inspect `sandvmm` caps/seccomp, host file modes/SUID, delete protection, volume teardown | `CapEff=0`, `vfs-rootfs*` `Seccomp=2 (2/2)`, 0 host SUID files, guest `0400` stored as `0660 (uid=987)`, `DeleteTemplate` returned `409 TEMPLATE_IN_USE`, volume deletion left **0 `EACCES` orphans** |

### 5.3 Existing Regression Suites (Zero Regressions)

| Suite | Result | Notes |
|---|---|---|
| `e2e/share-root-gate.sh` | **24 / 24 passed** | Escape matrix, API surface closure, host permissions intact |
| `e2e/overlayfs-isolation.sh` | **53 / 53 passed** | Read-only `overlay` isolation, hostile `refs` rejection, planted `.template` defenses intact |
| `e2e/protocol-version-e2e.sh` | **28 / 28 passed** | Protocol version negotiation, rejection, and survivor re-adoption intact |
| `e2e/seccomp.sh` | **34 / 34 active checks passed** | All runtime deny-list, capability, SUID neutrality, and identity-split checks passed (note: on the Ubuntu 22.04 test host, older glibc headers hit two pre-existing fallback numbers `454`/`455` in untouched `e2e/hardening-seccomp-probe.c`, already fixed on `origin/main` via `6126eb8`; `warden/src/seccomp.rs` enforces the real x86_64 `457`/`458`) |

---

## 6. Performance Benchmark Results (`overlay-rw` vs Read-Only `overlay`)

### 6.1 Testbed & Methodology

- **Environment**: Real KVM host (`x86_64`, `kvm_intel`), `small:1` single-VM pool (2 vCPU / 512 MB RAM), Seccomp enabled, `CapEff=0`, `LimitNOFILE=65536` (matching production systemd units).
- **Controlled Baseline**: Identical `ubuntu:24.04` rootfs (~86 MB) across all modes. `overlay-rw` was benchmarked at **1 layer, 5 layers, and 10 layers** (stacking realistic delta layers with `.layer.vstat` that also touch shared directories `/etc` and `/usr/share/doc` to stress cross-layer merging).
- **Measurement**: Persistent keep-alive HTTP client for control/exec RTT; in-guest `date +%s%N` for filesystem metadata and I/O workloads; forced lease expiry + tenant alternation on the 1-VM pool for cold swaps.
- **Comparison**: Post-optimization `overlay-rw` (1L / 5L / 10L) vs existing **read-only `overlay`** (writable I/O on read-only `overlay` runs inside `/workspace`).

### 6.2 Provisioning, Footprint, Cold/Warm Latency & Memory

| Metric | `overlay` (RO) | `overlay-rw` (1L) | `overlay-rw` (5L) | `overlay-rw` (10L) | vs Read-Only `overlay` |
|---|---:|---:|---:|---:|---|
| **CreateSandFS latency (p50 / mean)** | 2.6 / 2.6 ms | **2.4 / 2.4 ms** | **2.5 / 2.4 ms** | **2.5 / 2.6 ms** | Parity (~2.5 ms) |
| **Initial per-instance disk usage** | 20 KB | **24 KB** | **24 KB** | **24 KB** | Parity (KB-level zero-copy sharing) |
| **Cold swap (unmount+mount+exec) p50 / p95** | 4.6 / 5.2 ms | **6.4 / 7.2 ms** | **6.8 / 7.1 ms** | **7.9 / 8.3 ms** | +1.8 ms (1L); `< 8 ms` even at 10L |
| **Dirty-state cold remount (1,000 VStat entries) p50** | — | **10.8 ms** | — | — | +4.4 ms for loading compacted `vstat.snap` |
| **Warm exec latency p50 / p95 (N=50)** | 2.82 / 2.97 ms | **2.74 / 2.85 ms** | **2.75 / 2.82 ms** | **2.77 / 3.30 ms** | **Full parity (zero regression)** |
| **`sandvmm` `VmRSS`** | 39,240 KB | **39,328 KB** | **39,340 KB** | **39,356 KB** | +88 KB (1L) / +116 KB (10L) |

### 6.3 Metadata-Heavy Workloads (In-Guest Timing)

| Workload | `overlay` (RO) | `overlay-rw` (1L) | `overlay-rw` (5L) | `overlay-rw` (10L) | Observation |
|---|---:|---:|---:|---:|---|
| `find /usr` (cold / warm, ~2,708 entries) | 68 / 36 ms | **71 / 41 ms** | **72 / 41 ms** | **76 / 43 ms** | +3–5 ms; flat scaling from 1L to 10L |
| `ls -R /usr/lib /usr/share` (warm) | 26 ms | **30 ms** | **29 ms** | **32 ms** | +4 ms; stable across layer depth |
| `stat` all under `/usr/lib /usr/share` (warm) | 31 ms | **37 ms** | **35 ms** | **37 ms** | +6 ms |
| `ls -lR /usr/lib /usr/share` (cold / warm) | 116 / 77 ms | **141 / 104 ms** | **141 / 104 ms** | **144 / 108 ms** | ~1.2×–1.35×; near-constant 1L–10L |
| `/etc` full `open+read` scan | 23 ms | **23 ms** | **25 ms** | **27 ms** | 100% parity at 1L |
| 1,000 small files `create` | 118 ms | **134 ms** | **134 ms** | **133 ms** | +13.5% incl. `VStatStore` WAL append |
| 1,000 files `chmod 0640` | 41 ms | **41 ms** | **42 ms** | **41 ms** | **100% parity** |
| 1,000 files `chown 1000:1000` | 43 ms (`EPERM`) | **56 ms (succeeds)** | **56 ms (succeeds)** | **54 ms (succeeds)** | Persists virtual ownership cleanly |
| 1,000 files `stat` | 7 ms | **8 ms** | **8 ms** | **7 ms** | **Near parity** |
| 1,000 files `rm -rf` | 36 ms | **57 ms** | **57 ms** | **55 ms** | +21 ms for lower whiteout check & VStat delete |

### 6.4 File I/O Throughput & CoW Copy-Up Latency

| Workload | `overlay` (RO) | `overlay-rw` (1L) | Relative to RO `overlay` |
|---|---:|---:|---|
| 64 MB seq write (buffered) | 1,306.1 MB/s | **1,306.1 MB/s** | **100.0%** |
| 64 MB seq write (`conv=fdatasync`) | 344.1 MB/s | **344.1 MB/s** | **100.0%** |
| 64 MB seq read (warm) | 3,200.0 MB/s | **3,047.6 MB/s** | **95.2%** |
| 16 MB 4K write (buffered) | 200.0 MB/s | **200.0 MB/s** | **100.0%** |
| 16 MB 4K write (`conv=fdatasync`) | 134.5 MB/s | **133.3 MB/s** | **99.1%** |
| 50 MB lower-layer seq read (cold / warm) | 2,500.0 / 2,631.6 MB/s | **2,500.0 / 2,631.6 MB/s** | **100.0% parity** |
| **CoW copy-up (`notrunc` 1B write)** | Unsupported (`EROFS`) | **4KB: 5ms / 1MB: 5ms / 10MB: 12ms / 50MB: 40ms** | ~1.4 GB/s via `SYS_copy_file_range` |
| **50 MB lower-layer `O_TRUNC` overwrite** | Unsupported (`EROFS`) | **6 ms** | O(1) zero-copy fast path |

### 6.5 Real-World Agent Workloads

| Workload | `overlay` (RO) | `overlay-rw` (1L) | `overlay-rw` (10L) |
|---|---:|---:|---:|
| `tar xf --no-same-owner` (344 entries unpack / `rm -rf`) | 53 / 27 ms | **65 / 41 ms** | **69 / 43 ms** |
| `tar xf --same-owner` (default owner-preserving unpack / `rm -rf`) | Fails (`EPERM`) | **83 / 41 ms (succeeds)** | — |
| `apt-get update && apt-get install -y jq` | Unsupported (`EROFS`) | **16.5 s** (`update` 9.2 s + `install` 7.3 s) | — |
| Incremental `SaveAsTemplate` (after `apt-get install jq`) | Static dir only | **45.5 ms** (57,327 KB delta layer) | — |

### 6.6 Impact of Metadata Hot-Path Optimizations (`overlay-rw` 1L)

| Metric | Before Opt | After Opt | Speedup |
|---|---:|---:|---:|
| Cold swap p50 | 9.0 ms | **6.4 ms** | **1.4×** |
| Warm exec p50 | 3.90 ms | **2.74 ms** | **1.4×** |
| `find /usr` (warm) | 79 ms | **41 ms** | **1.9×** |
| `ls -R` (warm) | 87 ms | **30 ms** | **2.9×** |
| `statAll` (warm) | 128 ms | **37 ms** | **3.5×** |
| `ls -lR` (warm) | 315 ms | **104 ms** | **3.0×** |
| 1,000 files `stat` | 31 ms | **8 ms** | **3.9×** |
| 1,000 files `chmod` / `chown` | 93 / 113 ms | **41 / 56 ms** | **2.0–2.3×** |

---

## 7. Compatibility, Known Limitations & Operational Notes

### 7.1 Compatibility & Integration with `main` (`v0.1.3-alpha`)
- **Non-breaking wire protocol**: `OP_SET_FS_OVERLAY (op=2)` extends protocol v1 without altering existing ops; read-only `overlay` templates and deployments are unaffected.
- **Mixed-mode VM pools**: A single warm tinyVM dynamically serves both read-only `overlay` and `overlay-rw` SandFS instances without separate pools.
- **Alignment with `SaveAsTemplate` freeze (PR #88)**: In `v0.1.3-alpha`, `SaveAsTemplate` freezes active mounts before snapshotting. For `overlay-rw`, freezing triggers unmount + `revoke_agent_state()`, which automatically compacts `vstat.snap` and drains `vstat.wal` prior to delta export — fitting cleanly into the existing freeze lifecycle.

### 7.2 Known Limitations & Trade-Offs
1. **xattrs & POSIX ACLs**: `OverlayFsBackend` returns `ENODATA` for `getxattr`, empty for `listxattr`, and `EOPNOTSUPP` for `setxattr`/`removexattr` (intentionally avoiding `ENOSYS` so xattrs are not permanently disabled on the shared FUSE connection for other modes). Standard distros and `apt`/`yum`/`apk`/`pip`/`npm` work cleanly; workloads requiring persistent user xattrs or SELinux labels would require extending `VStatStore`.
2. **Device node creation**: `mknod()` permits regular files, FIFOs, and Unix sockets while denying `S_IFCHR`/`S_IFBLK` (`EPERM`) to preserve 0-cap isolation; standard `/dev/{null,zero,full,urandom,random,tty}` are pre-created by `warden` at `0666`.
3. **Single-writer exclusivity**: `opendir()`'s `KEEP_CACHE | CACHE_DIR` relies on Sandswap's per-volume exclusive mount lease. Out-of-band host writes directly into `upper/` while mounted are unsupported.
4. **Host file-descriptor limit (`RLIMIT_NOFILE`)**: Traversing a full distro rootfs (~10,000+ entries) holds `O_PATH` fds for active FUSE inodes in `virtiofsd`. Production systemd units already set `LimitNOFILE=65536`; manual/dev launches must ensure `ulimit -n >= 65536` (avoiding shell default `1024` `EMFILE`).
5. **First-write copy-up on very large lower files**: Non-truncating (`O_RDWR` without `O_TRUNC`) first writes to large lower files copy the full file (~1.4 GB/s locally; 50 MB ≈ 40 ms; remote NAS latency depends on backend throughput).

---

## 8. Proposed Code Change Map

*(No implementation code is included in this RFC PR; once the design is approved, code changes will follow in focused follow-up PRs.)*

| Component | Proposed Files | Responsibility |
|---|---|---|
| **virtiofsd Overlay Engine** | `vmm/virtiofsd/src/overlay/{mod,vstat,router}.rs` | `OverlayFsBackend`, `VStatStore`, `SandswapFs` dynamic router & unit tests |
| **VMM & Virtio-FS Plumbing** | `vmm/virtiofsd/src/{lib,filesystem,server}.rs`, `vmm/virtio-devices/src/fs.rs`, `vmm/vmm/src/{config,raw_parse,api/http/raw}.rs` | `OP_SET_FS_OVERLAY = 2`, two-phase activation, tripwire integration, `--sandswap-allowed-root` fence |
| **Warden Guest Mount** | `warden/src/mount/{workspace,hardening}.rs`, `warden/src/raw_server.rs` | `overlay-rw` single `MS_NOSUID\|MS_NODEV` bind-mount, skeleton perms, `/dev/*` `0666` fix |
| **Template & Volume Provisioning** | `sandlot/provision/template/{vstat,vstat_test,manager,extract_api}.go`, `imageimport/{archive,import}.go`, `cmd/template-tool/importcmd.go`, `provision/volume/volume.go` | Multi-layer OCI import/pull, `.layer.vstat` generation, incremental delta `SaveAsTemplate` (with redirect materialization), in-use `409` delete protection |
| **Control Plane & CLI** | `sandlot/core/{overlay,handler,commands,provision}.go`, `sandlot/vmm/{raw_client,client,launcher}.go`, `gateway/{identity,registry,handler,storage}/*`, `sandctl/api_human.go` | Zero-host-mount layer resolution, `OP_SET_FS_OVERLAY` client, quota propagation, `AllowsPackageInstall()`, API/CLI support |
| **E2E Verification** | `e2e/oci-rw-overlay.sh` | 42-assertion end-to-end verification suite |

---

## 9. Open Review Questions for the Community

We specifically invite feedback from maintainers and reviewers on the following design points before landing implementation PRs:

1. **Multi-queue lock granularity**: `OverlayFsBackend` currently uses a single `RwLock` for the inode table and `VStatStore.upper_meta`. Under high-concurrency multi-virtqueue workloads (`cargo build -j8`, `npm install`), should we shard these maps or wait for real multi-queue contention profiles?
2. **Large-image FD budgeting**: Should `sandvmm` proactively raise soft `RLIMIT_NOFILE` up to `min(rlim_max, 1_000_000)` at startup when `rlimit_nofile == 0`, or introduce an `O_PATH` fd pool / on-demand reopen for cold inodes in massive images (100k+ files)?
3. **NFSv3 / JuiceFS real-cluster benchmarks**: The design eliminates host `mount(2)` and xattrs specifically for shared storage, and current benchmarks were collected on local disk. What target shared-storage matrix (NFSv3, JuiceFS, CephFS) should gate the implementation PR?
4. **`VStatStore` WAL durability policy**: Currently `append_wal()` writes sequentially to page cache and `fsync`s + atomically compacts at 4 MiB or unmount/revoke (yielding parity on 1k `chmod`/`chown`). Should we expose a configurable WAL durability mode (`buffered` vs `periodic` vs `strict`)?
5. **Process-level immutable `.layer.vstat` cache**: Each `overlay-rw` mount currently loads `.layer.vstat` fresh (~88 KB RSS for Ubuntu 24.04). Should `SandswapFs` cache immutable `Arc<HashMap<String, VStatEntry>>` keyed by canonical layer path to push 10-layer cold swaps down toward ~5 ms?
