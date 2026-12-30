# SandFS `overlay-rw` v1 — Writable root with workspace-only template swaps

| Field | Value |
|---|---|
| Status | Implemented (v1) |
| Owners | Sandswap maintainers |
| Related | [Original request](https://github.com/ChaoyiHuang/sandswap/issues/104) · [Feature issue](https://github.com/ChaoyiHuang/sandswap/issues/107) · [SEP review](https://github.com/ChaoyiHuang/sandswap/pull/105#pullrequestreview-6512216114) |

## 1. Summary

**A package installed on an `overlay-rw` SandFS survives a VM switch, but
only `/workspace` survives a template attach or swap, even when the
template ref is unchanged.** For example, an agent can install `jq` on a
shared Ubuntu base and use it on another node. After a template swap it
keeps its project files and has to reinstall `jq` unless the template
already includes it.

This SEP describes the v1 behavior shipped on `main`. The host kernel
mounts the existing read-only OverlayFS template as the lower layer, and
the virtio-fs server merges that view with one private writable upper
layer. `/workspace` and `/home/agent` are separate writable bind mounts.
See [SandFS §1.3](https://github.com/ChaoyiHuang/sandswap/blob/main/docs/how-it-works/sandfs.md#13-overlay-rw--read-only-shared-base--per-sandfs-writable-upper).

## 2. Motivation and scope

`flat` materializes a full root directory for each SandFS. Read-only
`overlay` shares the base but rejects writes to system paths with `EROFS`.
With `overlay-rw`, creating a SandFS from a cached template only sets up
the volume layout and metadata; it does not copy the root filesystem. On a
template cache miss, the shared base is still fetched and unpacked. Each
volume pays for its own changes, including whole files copied into its
private upper layer on first write.

[Template import](../docs/building/templates.md) resolves OCI whiteouts
and opaque directories offline, and the existing overlay template store
serves both modes. V1 does not include an OCI runtime, incremental export
or capture: use `flat` to build and publish a reusable template. The
writable root needs neither a writable host OverlayFS mount nor a guest
kernel change.

## 3. User-visible contract

The [human API](https://github.com/ChaoyiHuang/sandswap/blob/main/docs/reference/human-api.md) requires a mode and template.
Create each writable overlay explicitly. There is no deployment switch.

```http
POST /human/sandfs
Content-Type: application/json

{"agent_id":"agent-123","mode":"overlay-rw","template":"ubuntu:24.04"}
```

| Guest path | Storage | VM switch, cold remount or migration | Attach or swap, including same ref |
|---|---|---|---|
| System paths such as `/usr`, `/etc`, `/var` | Shared lower and private upper | Keep changes | Discard changes |
| `/workspace` | Bind of `workspace/` | Keep | Keep |
| `/home/agent` | Bind of `home/` | Keep | Reset |
| `/tmp` | Guest tmpfs | Fresh on mount | Fresh on mount |

The gateway selects the exec profile from the SandFS mode. `overlay-rw`
uses the same install profile as `flat`, selected by the `install_packages`
wire flag, with the same ten ambient guest capabilities, the same seccomp
deny list and `NO_NEW_PRIVS`. Read-only `overlay` keeps the strict profile.
Agents cannot request the install profile on their own.

```http
POST /human/sandfs/{id}/swap-template
Content-Type: application/json

{"template_ref":"ubuntu:next","home":"reset"}
```

- `detach-template` waits for in-flight exec and file operations to finish
  without wiping private data. `attach-template` resets the detached volume
  as described in §4.5. `swap-template` does both. Installs in
  `/home/agent` (including language tools) are lost; dependencies installed
  under `/workspace` survive.
- Omitting `home` means `reset`. The gateway rejects `keep` and `archive`
  with HTTP 400 before draining. Provisioning also enforces `reset`.
  Ordinary `overlay` still defaults to `keep` and supports `archive` and
  `reset`.
- `freeze` returns `409 SANDFS_FREEZE_UNSUPPORTED`; the existing
  `SANDFS_FREEZE_FLAT_ONLY` error code applies to read-only `overlay`.
  `save-template` returns a mode-specific 409 before checking whether the
  volume is frozen.
- Template deletion checks gateway references and the provisioner's on-disk
  scan, including detached volumes (`TEMPLATE_IN_USE`). Missing layers after
  forced removal block cold activation. Deleting the SandFS removes all
  private storage, including workspace.

## 4. Design

### 4.1 Storage and mount layout

```text
<VolRoot>/<volume>/
  rootfs/         host read-only OverlayFS lower  ┐
  rootfs-upper/   private changes and metadata    ┴─ <alias>/rootfs
  workspace/      writable bind                     <alias>/workspace
  home/           writable bind                     <alias>/home
  .template       installed template ref
  .sandfs-id      signed volume identity, epoch and mode
```

The upper contains its own template stamp (which records the template it
was created for), a bounded copy-on-write (COW) metadata store and private
markers. The guest sees only the three routed directories above: `/`,
`/workspace` and `/home/agent`. The router hides control entries from
lookup and readdir and refuses changes to the volume root.

The merged root returns fixed synthetic `statfs` values. They reveal
neither backing capacity nor volume usage. The storage backend enforces quotas via
[`provision.quota_stamp_cmd`](../docs/operations/configuration/sandlot.md).
Storage errors such as `ENOSPC` propagate to the guest.

### 4.2 Activation, reuse and migration

1. Sandlot validates the volume identity, epoch and path. It also checks
   the mount record's `(mode, template_ref)` pair: a `flat` mount has no
   template ref, while both overlay modes require one. Synchronous exec,
   background exec and mount-only file operations all use the same cold
   path to prepare the node-local lower layer.
2. After tearing down the previous tenant on the node, sandlot requests the
   writable export. The VMM prepares it **before taking the filter lock**.
   It verifies that `rootfs/` is a kernel-mounted read-only OverlayFS and
   that `.template` matches the upper's template stamp. Any problem — a
   missing or invalid lower, a missing upper, a mismatched template stamp,
   an unresolved publication guard (see §4.6) or an invalid metadata
   header — leaves the previous export intact and fails the request.
3. While holding the lock, the VMM checks for cancellation and for any
   outstanding handles or inode references in the routed directories and in
   the overlay filesystem. Any live reference blocks reuse. It then revokes
   the old tenant and publishes the new backend, allow-list and alias
   together, so a cancelled or failed update can never become visible later.
   If the update fails after revocation starts, the VM is retired.
4. The warden binds the merged root read-write and mounts workspace and home
   as separate bind mounts. Warm commands reuse that mount. During
   migration, the old node releases its writer first; only then does
   another node mount the lower layer and open the upper on shared storage.

### 4.3 Control plane and protocol

[Protocols](https://github.com/ChaoyiHuang/sandswap/blob/main/docs/reference/protocols.md) defines the frames and alias rules.
Raw protocol v1 op 2 (`SET_FS_OVERLAY`) is the only way to enable the
backend; HTTP JSON cannot enable it. The VMM checks that `volume_dir`
equals the sole `allowed_dirs` entry under the device's share root. It
derives the fixed child paths itself, and the caller supplies no layer
list, metadata path, quota or template path. Plain `SET_FS`, including an
empty clear, deactivates it.

Both warden cold-mount operations (`OP_MOUNT_AND_EXEC` and
`OP_MOUNT_AND_ASYNC_EXEC`) require `volume_mode` from the identity record.
The warden rejects an absent or unknown mode without probing the volume
layout. Unknown operations fail closed. There is no fallback to a plain
export.

### 4.4 File operations

- **Lookup and deletion.** Upper entries take precedence. Readdir lists
  each name once and uses the same inode numbers as lookup. A whiteout
  (deletion marker) keeps a removed lower name hidden across remounts. An
  opaque marker makes a recreated directory start empty, hiding any lower
  entries.
- **Copy-up.** Opening a lower file for writing, changing its size or
  updating its timestamp copies it into the upper: the server stages a
  hidden temporary file in the destination's parent directory. It copies
  data with `copy_file_range`, falling back to bounded read/write calls.
  Truncating to zero skips the data copy. Copy-up preserves timestamps and
  seeds supported lower xattrs into the virtual store. The new file becomes
  visible through an atomic no-replace rename. Where that flag is
  unsupported, files use link then unlink, and directories use a destination
  check and rename under the single-writer lock. If it is unclear whether
  publication succeeded, or rollback fails, reuse is blocked.
- **Ownership.** Files inherited from the template default to `0:0`. On
  new files the server records the guest creator's uid/gid, so users such
  as `_apt` can manage them. Guest uid, gid, mode and xattrs are stored in
  the per-volume metadata store, so virtual `chmod`, `chown` and xattr
  updates need no data copy. Host files in the upper remain group-writable,
  and directories keep group access and setgid, so a restrictive guest
  mode cannot prevent host cleanup.
- **Rename and link.** A lower-backed directory is moved by writing a
  validated internal redirect. Rename metadata lookups cover only the
  directory's exact entry and its `path/` descendants, skipping unrelated
  entries in the same parent. Creating a hard link copies up the source if
  needed, then creates a host hard link and shares the virtual metadata
  across all link names. Rename, unlink and reusing a name update the alias
  set. An open file that is unlinked keeps its attributes and inode
  snapshot until it is closed. Hard links and renames that cross between
  the merged root and the workspace or home mounts return `EXDEV`.
- **Xattrs.** Virtual xattrs accept nonempty names up to 255 bytes and
  values up to 64 KiB. Oversized inputs return `E2BIG`; metadata-store
  limits return `ENOSPC`. Symlink xattrs and writes to internal or POSIX ACL
  xattr names return `EOPNOTSUPP`. Access checks use uid/gid/mode. File
  capability and SELinux labels are virtual data only and confer no
  privileges.
- **Nodes.** The backend accepts regular files, FIFOs and sockets through
  `mknod`. Character and block devices return `EPERM`.

**Guest-visible limits.** Copy-up preserves the FUSE node ID and guest
`st_ino`. Because the inode number is derived from the path, hard-link
names have different numbers and a rename changes it. Host `ctime` does
not advance for metadata-only virtual edits. Workspace and home keep
normal host filesystem semantics. See [tool behavior](https://github.com/ChaoyiHuang/sandswap/blob/main/docs/operations/troubleshooting.md#overlay-rw-guest-visible-filesystem-semantics)
for how this affects archives and change detection.

### 4.5 Template change and recovery

**Retrying creation keeps the template already installed in the volume.**
`EnsureVolume` uses the installed `.template` even if the retry names
another ref. It verifies the template stamp of an existing upper, creates a
missing upper, and refuses to discard an existing upper whose template
stamp it cannot verify.

**Every template attach or swap resets the upper and home.** The gateway
serializes template changes while the SandFS is detached. Exec and file
operations stay blocked until the record becomes active.

1. The provisioner checks ownership and mode against the signed
   `.sandfs-id` identity stamp. A changed template ref is resolved or pulled
   and its layers are checked before the reset; a same-ref attach skips
   this.
2. It moves the old upper into a hidden stash directory and resets home. It
   never touches workspace.
3. For a changed ref it atomically replaces `.template` **before** creating
   the new upper. A same-ref attach leaves the marker unchanged.
4. It creates an empty upper and writes its template stamp, then deletes
   old stashes on a best-effort basis.
5. The gateway writes the template ref, minimum resource spec and active
   status together.

A failure before the marker changes can still discard existing installs. A
crash after the marker changes can leave the upper missing or carrying the
wrong template stamp, which blocks activation. Reissuing the operation
while detached performs the reset again, even if a previous attempt already
created a valid upper. This is safe because nothing can write to the volume
between attempts, and the template ref alone does not prove that the reset
completed.

### 4.6 Security and durability

**Host and guest boundaries.** `sandvmm` runs under a separate,
host-selected uid/gid (injected through the ConfigMap on Kubernetes); in
enforced deployments it has `CapEff=0` and per-thread `Seccomp=2`. Socket
permissions, peer uid and the per-VM token protect the API (`--api-gid`,
`--api-allowed-uid`, `--api-token-fd`). The virtio-fs worker seccomp rules
allow `pread64`, `pwrite64`, `rseq`, `membarrier` and `sched_yield`. The
mode requires no additional `--sandswap-allowed-root` entry. The server
treats the upper as untrusted: it anchors access to directory file
descriptors, rejects symlinks on control paths, and validates names,
lengths, entry types and redirects. The kernel enforces the read-only lower
layer.

The [warden](../docs/how-it-works/isolation-and-swap.md) mounts the volume
`nosuid,nodev`, resolves bind targets through directory file descriptors
(so planted symlinks cannot redirect a mount), masks sensitive `/proc`
entries and exposes only a minimal `/dev`. It sets `/dev/null` to `0666`
even under a restrictive umask and binds a local resolver file read-only
over `/etc/resolv.conf` without attempting a write first. The install
profile withholds `CAP_SETFCAP` and `CAP_NET_RAW`. Group 0 can use ICMP
echo datagrams through `ping_group_range`. Platform credentials are
delivered per execution and never stored in the volume.

**Metadata.** The upper's COW B+tree stores virtual attributes, directory
redirects and hard-link aliases. When opening a non-empty store, the server
checks both header copies and their generation numbers. It verifies
checksums on pages, allocation bitmaps and xattr blobs as it reads them.
Reads check the cache first. Activation does no tree scan, log replay or
staging sweep, and ignores hidden temporary names. Corrupt or conflicting
state fails closed when detected.

The store allows at most 524,288 live paths and 64 MiB of encoded entries,
including at most 4 MiB of xattrs; the on-disk file can be larger. Inodes,
handles and directory listings also have limits. Operations that exceed a
limit fail with `EMFILE` or `ENOMEM` as appropriate.

Mutations are committed in background batches. Guest `fsync`/`fsyncdir`
and attachment release (revoke or destroy) flush pending metadata. On a
dirty release, the store is compacted when its page high-water mark (the
highest page index allocated so far) exceeds `2 × allocated pages + 1,024`:
the server syncs a temporary file, atomically replaces the store and syncs
the parent directory. Activation never compacts. Commit and sync failures
stay latched for the attachment and block reuse.

**Publication and recovery.** Before making a namespace change in the upper
that relies on new metadata, the server hard-links the metadata file to a
private guard name. Creates, copy-up, parent creation, renames, links,
unlinks and whiteouts can share one guard until `fdatasync` makes the
corresponding metadata durable; metadata-only changes need no guard. The
guard relies on ordered namespace recovery: if a crash keeps the directory
change, it must also keep the earlier guard link. The backend must support
hard links, ordered namespace recovery across directories, file
`fdatasync` and directory `fsync`. Use synchronous NFS exports. See the
[storage contract](https://github.com/ChaoyiHuang/sandswap/blob/main/docs/operations/storage.md#1-the-storage-contract)
for the `overlay-rw` upper requirements.

Removing the guard does not fsync the directory, so power loss can leave a
stale guard behind even after a successful flush. Activation refuses any
leftover guard because it cannot tell a stale guard from an interrupted
update. **Never remove the guard by hand.** [Restore the upper and metadata
together](https://github.com/ChaoyiHuang/sandswap/blob/main/docs/operations/troubleshooting.md#3-crash-recovery-expectations)
from a consistent backup, or use `swap-template` to reset the upper and
home, keep workspace and reinstall packages.

## 5. Alternatives

| Approach | Trade-off |
|---|---|
| Flat build and capture | Good for publishing images. For private installs, each SandFS must materialize a full root tree. |
| Reflink (copy-on-write clone) or filesystem snapshots | Requires backend-specific support across the whole storage fleet. |
| Writable host OverlayFS | Needs upper-filesystem features the shared-storage contract does not require. |
| Hard-link mirror (hard-link every template file into each volume) | Adds per-volume work proportional to the template and makes write isolation harder. |
| Guest-side overlay or a second FUSE server | Requires a guest kernel change or an extra hop on the command path. |

## 6. Comparison with the original RFC

The [original RFC and prototype measurements](https://github.com/ChaoyiHuang/sandswap/blob/c0acc1a6cc7a527a3fa8dcfaebf5ed76df092847/docs/proposals/sandfs-oci-rw-overlay.md)
describe a different data path. The table records which parts shipped.

| Area | Original prototype | Implemented v1 |
|---|---|---|
| Lower | Multiple OCI layers in virtiofsd | One host read-only overlay, offline image import |
| Root and binds | One merged volume root | Merged root plus separate workspace and home |
| Metadata | Per-layer state, snapshot and WAL | Bounded upper COW store with publication guard |
| Activation | Load per-layer and instance state | Verify the read-only lower, volume identity and template stamp, check guard and headers, fetch pages on demand |
| Capture and swap | Incremental export | Workspace-only attach and swap, no capture |
| Quotas | Internal accounting and scans | Backend quota hook |

## 7. Verification

| Evidence | Coverage |
|---|---|
| [End-to-end suite §6.2](https://github.com/ChaoyiHuang/sandswap/blob/main/docs/testing/e2e.md#62-overlay-rwsh--writable-upper-overlay-rw-battery) and [`overlay-rw.sh`](https://github.com/ChaoyiHuang/sandswap/blob/66bdc368b5bd7b6edbb5e858d4ad59c75684416b/e2e/overlay-rw.sh) | Metadata-only create, private writes and isolation, cold remount, same-ref reset, refusal of `freeze`/`save-template`, template pinning, metadata size and VMM restart. With the Ubuntu fixture it installs packages via `apt`, reinstalls `dash` over lower files, checks whiteouts and name reuse by removing and reinstalling `jq`, verifies ACL refusal and installs `build-essential`. |
| [Guest probe](https://github.com/ChaoyiHuang/sandswap/blob/66bdc368b5bd7b6edbb5e858d4ad59c75684416b/e2e/overlay-rw-metadata.c) | Hidden control names, directory moves, hard links, open-unlink snapshots, truncation, long keys, xattr round trips and quota reclamation. |
| [Provisioning tests](https://github.com/ChaoyiHuang/sandswap/blob/66bdc368b5bd7b6edbb5e858d4ad59c75684416b/sandlot/provision/volume/overlay_rw_test.go) | Installed-ref create retry, unverifiable stamps, same-ref upper and home reset, and missing upper recovery. |
| [Overlay tests](https://github.com/ChaoyiHuang/sandswap/blob/66bdc368b5bd7b6edbb5e858d4ad59c75684416b/vmm/virtiofsd/src/sandswapfs_tests.rs) and [COW tests](https://github.com/ChaoyiHuang/sandswap/blob/66bdc368b5bd7b6edbb5e858d4ad59c75684416b/vmm/virtiofsd/src/sandswapfs_cow_tests.rs) | Guards, rollback, sync errors, fuzz-style parser checks, corruption, bounds, lookup reference cleanup, hard-link metadata, ACL refusal and bounded rename scans. |
| [NFS tests §3.1](https://github.com/ChaoyiHuang/sandswap/blob/main/docs/operations/storage.md#31-focused-overlay-rw-tests-on-nfs) | Focused guard, rollback and sync checks on a synchronous export. Storage power loss is outside this test. |

The existing [share-root gate](../e2e/share-root-gate.sh),
[overlay isolation](../e2e/overlayfs-isolation.sh),
[protocol version](../e2e/protocol-version-e2e.sh) and [seccomp](../e2e/seccomp.sh)
suites cover isolation and compatibility. The [worker rule test](https://github.com/ChaoyiHuang/sandswap/blob/66bdc368b5bd7b6edbb5e858d4ad59c75684416b/vmm/virtio-devices/src/seccomp_filters.rs#L586)
and [syscall census](https://github.com/ChaoyiHuang/sandswap/blob/66bdc368b5bd7b6edbb5e858d4ad59c75684416b/security/seccomp-syscall-census.sh) check the syscall policy.

Code and test links in this section are pinned to `66bdc36` (the revision
tested in PR #143); links to documentation use `main`. [PR #133](https://github.com/ChaoyiHuang/sandswap/pull/133)
records a passing 73/73 check run on each of ext4 and synchronous loopback
NFSv4.2 at its tested revision. [PR #143](https://github.com/ChaoyiHuang/sandswap/pull/143)
records a later 72/72 end-to-end round with the Ubuntu package path enabled.
The two rounds ran different suites. The earlier prototype and focused
I/O measurements do not establish a v1 end-to-end latency budget.

## 8. Deployment

`sandctl` defaults to `flat`; the only opt-in is to select `mode=overlay-rw`
at SandFS creation. Deploy the gateway, provisioner, sandlot, VMM and warden
together so that mode validation, storage layout, raw op 2 and both warden
mount requests all support the new mode. Existing `flat` and `overlay`
volumes keep their current behavior.

## 9. Risks and mitigations

| Risk | Mitigation |
|---|---|
| First write to a large lower file copies the whole file into the upper | Truncating to zero skips the copy. Measure first write separately from activation. |
| Metadata growth and slow release | Rename metadata scans skip unrelated names. Bounded storage and batched commits limit growth and writes. A sparse store can still be rewritten in full on a dirty release. |
| Interrupted swap or inconsistent upper | Check template stamps, block activation while a guard is unresolved, and keep the volume detached during repair. |
| Tools that assume ordinary filesystem behavior | Check virtual attributes directly. Put data that needs real host inode semantics in `/workspace`. |

## 10. Remaining validation

- Extend package coverage to `dnf` and `apk`. For other shared storage
  backends, verify they meet the [`overlay-rw` upper requirements](https://github.com/ChaoyiHuang/sandswap/blob/main/docs/operations/storage.md#1-the-storage-contract)
  in the storage contract — hard links, ordered namespace recovery across
  directories, file `fdatasync` and directory `fsync` — including cross-node
  handoff and crash ordering.
- Measure each storage backend against read-only `overlay` on matched
  hardware. Run the [agent latency](../e2e/latency-benchmark-aiagent.sh)
  and [unmount](../e2e/latency-benchmark-unmount.sh) harnesses with clean
  and populated uppers, and report warm and cold P50/P95, first write versus
  truncate, and dirty release with and without compaction separately.
  Warm P95 should stay within run-to-run noise. There is no agreed cold P95
  budget or in-tree `overlay-rw` benchmark baseline yet.
