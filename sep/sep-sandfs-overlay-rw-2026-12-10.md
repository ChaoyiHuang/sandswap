# SandFS `overlay-rw` v1 — Writable root with workspace-only template swaps

| Field | Value |
|---|---|
| Status | Implemented (v1) |
| Owners | Sandswap maintainers |
| Related | [Original request](https://github.com/ChaoyiHuang/sandswap/issues/104) · [Feature issue](https://github.com/ChaoyiHuang/sandswap/issues/107) · [SEP review](https://github.com/ChaoyiHuang/sandswap/pull/105#pullrequestreview-6512216114) |

## 1. Summary

**A package installed on an `overlay-rw` SandFS survives a VM switch, but
only `/workspace` survives a template attach or swap, even with the same
ref.** For example, an agent can install `jq` on a shared Ubuntu base and
use it on another node. After a template swap it keeps its project files
and has to reinstall `jq` unless the template already includes it.

This SEP records the v1 behavior on `main`. The host mounts the existing
read-only OverlayFS template as one lower. The virtio-fs server merges
that view with one private writable upper. Workspace and home are separate
writable binds. See [SandFS §1.3](https://github.com/ChaoyiHuang/sandswap/blob/main/docs/how-it-works/sandfs.md#13-overlay-rw--read-only-shared-base--per-sandfs-writable-upper).

## 2. Motivation and scope

`flat` materializes a root per SandFS. Read-only `overlay` shares the base
but rejects system writes with `EROFS`. With `overlay-rw`, creation from a
cached template writes only the volume layout and metadata. A cache miss
can still fetch and unpack the shared base. Each volume pays for its own
changes, including whole files copied up on first write.

[Template import](../docs/building/templates.md) resolves OCI whiteouts
and opaque directories offline. The existing overlay template store serves
both modes. V1 has no runtime OCI stack, incremental export or capture.
Use `flat` to build and publish a reusable template. The writable root needs
neither a writable host OverlayFS mount nor a guest kernel change.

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

The gateway derives the exec profile from the SandFS mode. The wire flag
`install_packages` selects the same ten ambient guest capabilities as `flat`,
with the same seccomp deny list and `NO_NEW_PRIVS`. Read-only `overlay` uses
the strict profile. Agents cannot request the install profile independently.

```http
POST /human/sandfs/{id}/swap-template
Content-Type: application/json

{"template_ref":"ubuntu:next","home":"reset"}
```

- `detach-template` drains execution and file operations without wiping
  private data. `attach-template` resets the detached volume as described
  in §4.5. `swap-template` combines both steps. Home installs disappear,
  including language tools. Dependencies under `/workspace` survive.
- Omitted `home` means `reset`. The gateway rejects `keep` and `archive`
  with HTTP 400 before draining. Provisioning also enforces reset. Ordinary
  `overlay` still defaults to `keep` and supports `archive` and `reset`.
- `freeze` returns `409 SANDFS_FREEZE_UNSUPPORTED`. The code
  `SANDFS_FREEZE_FLAT_ONLY` applies to read-only `overlay`. `save-template`
  returns a mode-specific 409 before checking whether the volume is frozen.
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

The upper contains a separate template stamp, a bounded copy-on-write
(COW) metadata store and private markers. The guest sees only the three
routed directories above. The router hides control entries from lookup and
readdir and refuses mutations of the volume root.

The merged root returns fixed synthetic `statfs` values. They reveal
neither backing capacity nor volume usage. The storage backend enforces quotas via
[`provision.quota_stamp_cmd`](../docs/operations/configuration/sandlot.md).
Storage errors such as `ENOSPC` propagate to the guest.

### 4.2 Activation, reuse and migration

1. Sandlot validates identity, epoch and path. It checks the mount record's
   `(mode, template_ref)` pair. A flat mount carries no ref. Both overlay
   modes require one. Synchronous exec, background exec and mount-only file
   operations use the same cold path to prepare the node-local lower.
2. After tenant teardown on the node, sandlot requests the writable export.
   The VMM prepares it **before taking the filter lock**. It verifies that
   `rootfs/` is a kernel-mounted read-only OverlayFS and that `.template`
   matches the upper stamp. A missing or invalid lower, missing upper,
   mismatched stamp, unresolved guard or invalid metadata header leaves
   the previous export intact and fails the request.
3. Under the lock, the VMM checks cancellation and outstanding handles and
   inode references across both routed and overlay namespaces. Live references
   block reuse. It revokes the old tenant and publishes the backend, allow-list
   and alias together. A cancelled or failed update cannot go live later.
   Failure once revocation starts retires the VM.
4. The warden binds the merged root read-write and binds workspace and home
   separately. Warm commands reuse the mount. Migration releases the old
   writer before another node mounts its lower and opens the shared upper.

### 4.3 Control plane and protocol

[Protocols](https://github.com/ChaoyiHuang/sandswap/blob/main/docs/reference/protocols.md) defines the frames and alias rules.
Raw protocol v1 op 2 (`SET_FS_OVERLAY`) is the only way to enable the backend.
HTTP JSON cannot enable it. The VMM checks that `volume_dir` equals the sole
`allowed_dirs` entry under the device's share root. It derives fixed child
paths locally. The caller supplies no layer list, metadata path, quota or
template path. Plain `SET_FS`, including an empty clear, deactivates it.

Both warden cold mount operations require `volume_mode` from the identity
record. The warden rejects an absent or unknown mode without probing the
volume layout. Unknown operations fail closed. There is no fallback to a
plain export.

### 4.4 File operations

- **Lookup and deletion.** Upper entries take precedence. Readdir merges
  names once and uses the same inode numbers as lookup. A whiteout keeps a
  removed lower name hidden across remounts. An opaque marker makes a
  recreated directory start empty.
- **Copy-up.** A write-open, size change or timestamp update on a lower
  file stages a hidden file in the destination's parent. The server uses
  `copy_file_range` with a bounded read/write fallback. Truncating to zero
  skips the data copy. Copy-up preserves timestamps and seeds supported
  lower xattrs into the virtual store. Publication uses an atomic no-replace
  rename. Where that flag is unsupported, files use link then unlink and
  directories use a destination check and rename under the single-writer
  lock. Uncertain publication or failed rollback blocks reuse.
- **Ownership.** Base files default to `0:0`. The server records the guest
  creator's uid/gid on new files so users such as `_apt` can manage them.
  Guest uid, gid, mode and xattrs live in the per-volume store. Virtual
  `chmod`, `chown` and xattr updates need no data copy. Host upper files
  remain group-writable and directories retain group access and setgid,
  so a restrictive guest mode cannot prevent host cleanup.
- **Rename and link.** A lower-backed directory moves through a validated
  internal redirect. Metadata lookups for rename cover the exact key and
  its `path/` descendants, skipping unrelated siblings. Creating a hard
  link copies up the source if needed, creates a host hard link and shares
  virtual metadata across aliases. Rename, unlink and name reuse update
  the alias set. An open unlinked file keeps its attribute and inode
  snapshot until release. Links and renames across the merged root and
  the workspace or home backend return `EXDEV`.
- **Xattrs.** Virtual xattrs accept nonempty names up to 255 bytes and
  values up to 64 KiB. Oversized inputs return `E2BIG`. Store limits return
  `ENOSPC`. Symlink xattrs and writes to internal or POSIX ACL xattr names
  return `EOPNOTSUPP`. Access checks use uid/gid/mode. File capability and
  SELinux labels are virtual data only and confer no privileges.
- **Nodes.** The backend accepts regular files, FIFOs and sockets through
  `mknod`. Character and block devices return `EPERM`.

**Guest-visible limits.** Copy-up preserves the FUSE node ID and guest
`st_ino`. The inode number derives from the path, so hard-link names have
different numbers and rename changes it. Host `ctime` does not advance for
virtual metadata-only edits. Workspace and home retain host filesystem
semantics. See [tool behavior](https://github.com/ChaoyiHuang/sandswap/blob/main/docs/operations/troubleshooting.md#overlay-rw-guest-visible-filesystem-semantics)
for archive and change-detection implications.

### 4.5 Template change and recovery

**Create retries preserve the installed volume.** `EnsureVolume` uses the
installed `.template` even if the retry names another ref. It verifies an
existing upper stamp, creates a missing upper and refuses to discard an
existing upper whose stamp it cannot verify.

**Every template attach or swap resets the upper and home.** The gateway
serializes changes while the SandFS is detached. Exec and file
operations stay blocked until the record becomes active.

1. The provisioner checks ownership and mode against the signed stamp.
   Only a changed ref requires resolving or pulling the target and checking
   its layers before the reset.
2. It moves the old upper into a hidden stash and resets home. It never
   touches workspace.
3. For a changed ref it atomically replaces `.template` **before** creating
   the new upper. A same-ref attach leaves the marker in place.
4. It creates and stamps an empty upper, then removes old stashes on a
   best-effort basis.
5. The gateway writes the ref, minimum resources and active status together.

A failure can discard installs even before the marker changes. A crash
after the marker changes can leave the upper missing or mismatched, which blocks
activation. Reissuing the operation while detached repeats the reset,
even if a previous attempt already created a valid upper. This is safe
because nothing can write between attempts. Checking the ref alone cannot
establish success.

### 4.6 Security and durability

**Host and guest boundaries.** `sandvmm` runs under a separate, host-selected
uid/gid (injected through the ConfigMap on Kubernetes), with `CapEff=0` and
per-thread `Seccomp=2` in enforced deployments. Socket permissions, peer uid
and the per-VM token protect the API (`--api-gid`, `--api-allowed-uid`,
`--api-token-fd`). The virtio-fs worker rules cover `pread64`, `pwrite64`,
`rseq`, `membarrier` and `sched_yield`. The mode adds no `--sandswap-allowed-root`.
The server treats the upper as untrusted, anchors access to directory file
descriptors, rejects symlinks on control paths and validates names, lengths,
entry types and redirects. The kernel enforces the read-only lower.

The [warden](../docs/how-it-works/isolation-and-swap.md) keeps `nosuid,nodev`,
anchored bind targets, masked proc and a minimal dev. It sets `/dev/null`
to `0666` even under a restrictive umask and binds a local resolver file
read-only over `/etc/resolv.conf` without attempting a write first.
The install profile withholds `CAP_SETFCAP` and `CAP_NET_RAW`. Group 0 can
use ICMP echo datagrams through `ping_group_range`. Platform credentials
are delivered per execution and stay out of persistent storage.

**Metadata.** The upper's COW B+tree stores virtual attributes, directory
redirects and hard-link aliases. The server checks both header generations
when it opens a populated store. It verifies checksums on pages, allocation
bitmaps and xattr blobs as it reads them. Reads consult the cache first.
Activation skips tree scans, log replay and staging sweeps. Hidden temporary
names are ignored. Corrupt or conflicting state fails closed when detected.

The store allows 524,288 live paths and 64 MiB of encoded entries, including
at most 4 MiB of xattrs. The on-disk file can be larger.
Inodes, handles and directory listings also have bounds. Operations that
exceed them fail with `EMFILE` or `ENOMEM` as applicable.

Mutations commit in background batches. Guest `fsync` and `fsyncdir` and
attachment release (revoke or destroy) flush pending metadata. On dirty
release the store compacts if the page high-water mark exceeds
`2 × allocated pages + 1,024`. It syncs a temporary file, atomically replaces
the store and syncs the parent directory. Activation never compacts.
Commit and sync failures remain latched for the attachment and block reuse.

**Publication and recovery.** Before publishing an upper namespace change
that depends on new metadata, the server hard-links the metadata file to a
private guard name. Creates, copy-up, parent creation, renames, links,
unlinks and whiteouts can share one guard until `fdatasync` makes the
corresponding metadata durable. Virtual-only changes need no such link.
The backend must support hard links, ordered namespace recovery across
directories, file `fdatasync` and directory `fsync`. Use synchronous NFS
exports. See [storage contract, row 15](https://github.com/ChaoyiHuang/sandswap/blob/main/docs/operations/storage.md#1-the-storage-contract).

Guard removal has no extra directory sync. Power loss can leave a stale
guard even after a successful flush. Activation refuses any leftover guard
because it cannot distinguish that case from an interrupted update.
**Never remove the guard by hand.** [Restore the upper and metadata together](https://github.com/ChaoyiHuang/sandswap/blob/main/docs/operations/troubleshooting.md#3-crash-recovery-expectations)
from a consistent backup, or use `swap-template` to reset the upper and home,
keep workspace and reinstall packages.

## 5. Alternatives

| Approach | Trade-off |
|---|---|
| Flat build and capture | Useful for publishing images. Private installs require materializing a full tree. |
| Reflink or snapshot | Requires backend-specific support across the storage fleet. |
| Writable host OverlayFS | Requires upper filesystem features beyond the shared-storage contract. |
| Hard-link mirror | Adds per-volume work proportional to the template and complicates write isolation. |
| Guest overlay or a second FUSE server | Requires a guest kernel change or another hop on the command path. |

## 6. Comparison with the original RFC

The [original RFC and prototype measurements](https://github.com/ChaoyiHuang/sandswap/blob/c0acc1a6cc7a527a3fa8dcfaebf5ed76df092847/docs/proposals/sandfs-oci-rw-overlay.md)
describe a different data path. The table records which parts shipped.

| Area | Original prototype | Implemented v1 |
|---|---|---|
| Lower | Multiple OCI layers in virtiofsd | One host read-only overlay, offline image import |
| Root and binds | One merged volume root | Merged root plus separate workspace and home |
| Metadata | Per-layer state, snapshot and WAL | Bounded upper COW store with publication guard |
| Activation | Load per-layer and instance state | Verify the read-only lower and stamps, check guard and headers, fetch pages on demand |
| Capture and swap | Incremental export | Workspace-only attach and swap, no capture |
| Quotas | Internal accounting and scans | Backend quota hook |

## 7. Verification

| Evidence | Coverage |
|---|---|
| [End-to-end suite §6.2](https://github.com/ChaoyiHuang/sandswap/blob/main/docs/testing/e2e.md#62-overlay-rwsh--writable-upper-overlay-rw-battery) and [`overlay-rw.sh`](https://github.com/ChaoyiHuang/sandswap/blob/66bdc368b5bd7b6edbb5e858d4ad59c75684416b/e2e/overlay-rw.sh) | Metadata-only create, private writes and isolation, cold remount, same-ref reset, capture refusals, template pinning, metadata size and VMM restart. With the Ubuntu fixture it installs packages via `apt`, reinstalls `dash` over lower files, checks whiteouts and name reuse by removing and reinstalling `jq`, verifies ACL refusal and installs `build-essential`. |
| [Guest probe](https://github.com/ChaoyiHuang/sandswap/blob/66bdc368b5bd7b6edbb5e858d4ad59c75684416b/e2e/overlay-rw-metadata.c) | Hidden control names, directory moves, hard links, open-unlink snapshots, truncation, long keys, xattr round trips and quota reclamation. |
| [Provisioning tests](https://github.com/ChaoyiHuang/sandswap/blob/66bdc368b5bd7b6edbb5e858d4ad59c75684416b/sandlot/provision/volume/overlay_rw_test.go) | Installed-ref create retry, unverifiable stamps, same-ref upper and home reset, and missing upper recovery. |
| [Overlay tests](https://github.com/ChaoyiHuang/sandswap/blob/66bdc368b5bd7b6edbb5e858d4ad59c75684416b/vmm/virtiofsd/src/sandswapfs_tests.rs) and [COW tests](https://github.com/ChaoyiHuang/sandswap/blob/66bdc368b5bd7b6edbb5e858d4ad59c75684416b/vmm/virtiofsd/src/sandswapfs_cow_tests.rs) | Guards, rollback, sync errors, fuzz-style parser checks, corruption, bounds, lookup reference cleanup, hard-link metadata, ACL refusal and bounded rename scans. |
| [NFS tests §3.1](https://github.com/ChaoyiHuang/sandswap/blob/main/docs/operations/storage.md#31-focused-overlay-rw-tests-on-nfs) | Focused guard, rollback and sync checks on a synchronous export. Storage power loss is outside this test. |

The existing [share-root gate](../e2e/share-root-gate.sh),
[overlay isolation](../e2e/overlayfs-isolation.sh),
[protocol version](../e2e/protocol-version-e2e.sh) and [seccomp](../e2e/seccomp.sh)
suites cover isolation and compatibility. The [worker rule test](https://github.com/ChaoyiHuang/sandswap/blob/66bdc368b5bd7b6edbb5e858d4ad59c75684416b/vmm/virtio-devices/src/seccomp_filters.rs#L586)
and [syscall census](https://github.com/ChaoyiHuang/sandswap/blob/66bdc368b5bd7b6edbb5e858d4ad59c75684416b/security/seccomp-syscall-census.sh) check the syscall policy.

[PR #133](https://github.com/ChaoyiHuang/sandswap/pull/133) records 73/73 checks on both ext4 and
synchronous loopback NFSv4.2 at its tested revision. [PR #143](https://github.com/ChaoyiHuang/sandswap/pull/143)
records a later 72/72 end-to-end round with the Ubuntu package path enabled.
Those counts refer to different suites. The earlier prototype and focused
I/O measurements do not establish a v1 end-to-end latency budget.

## 8. Deployment

`sandctl` defaults to `flat`. Selecting `mode=overlay-rw` at creation is the
only opt-in. Deploy gateway, provisioner, sandlot, VMM and warden together
so mode validation, storage layout, raw op 2 and both warden mount requests
agree. Existing `flat` and `overlay` volumes keep their behavior.

## 9. Risks and mitigations

| Risk | Mitigation |
|---|---|
| First write copies a large lower file | Truncating to zero avoids the copy. Measure first write separately from activation. |
| Metadata growth and slow release | Rename skips unrelated names. Bounded storage and group commit limit growth and writes. Sparse stores can still incur a full rewrite on dirty release. |
| Interrupted swap or inconsistent upper | Check stamps, block activation on an unresolved guard and keep the volume detached during repair. |
| Package or tool assumptions | Check virtual attributes directly. Use workspace for data that needs host inode semantics. |

## 10. Remaining validation

- Extend package coverage to `dnf` and `apk`. Validate additional shared
  backends against row 15, including cross-node handoff and crash ordering.
- Establish matched-hardware results for each backend against read-only
  `overlay`. Use the [agent latency](../e2e/latency-benchmark-aiagent.sh)
  and [unmount](../e2e/latency-benchmark-unmount.sh) harnesses with clean
  and populated uppers. Report warm and cold P50/P95, first write versus
  truncate, and dirty release with and without compaction separately.
  Warm P95 should stay within run-to-run noise. There is no agreed cold P95
  budget or in-tree `overlay-rw` benchmark baseline yet.
