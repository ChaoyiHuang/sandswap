# SandFS `overlay-rw` v1 — Writable root with workspace-only template swaps

| Field | Value |
|---|---|
| Status | Proposed |
| Owners | Sandswap maintainers |
| Related | [Issue #104](https://github.com/ChaoyiHuang/sandswap/issues/104) · [PR #105](https://github.com/ChaoyiHuang/sandswap/pull/105) · [v1 review](https://github.com/ChaoyiHuang/sandswap/pull/105#issuecomment-7642042823) |

## 1. Summary

An agent can create a SandFS from a shared Ubuntu template, install `jq`
with `apt`, and use it after moving to a different tinyVM. When the operator
changes the template, **only `/workspace` survives**. The agent starts with a
clean root and home on the new template.

This Sandswap Enhancement Proposal (SEP) adds an opt-in volume mode,
`overlay-rw`, for shared storage. The host builds the same read-only
OverlayFS view as [`overlay`](../docs/how-it-works/sandfs.md). The virtio-fs
server merges that single **lower** with a private writable **upper**.
The guest sees the result as its **merged root**. The two writable binds
for workspace and home stay separate. Existing `flat` and `overlay`
volumes keep their behavior and defaults.

## 2. Motivation and scope

`flat` supports OS package installation but materializes a root per SandFS.
At fleet scale that costs storage and creates writeback pressure, as seen in
the [bare-metal load benchmark](../docs/benchmark/baremetal-load.md).
`overlay` shares the template cheaply but returns `EROFS` on writes to
system paths. Agents need both properties on NFS, JuiceFS, CephFS and
similar shared filesystems.

V1 targets fast creation from a cached template, per-instance package
installation and space proportional to the changes. A template cache miss
may still fetch and extract the shared base once. No step requires a
writable host OverlayFS, reflink, snapshot, host xattr support, guest kernel
change or device hotplug.

Standard OCI images continue through [`template-tool import`](../docs/building/templates.md),
which resolves image whiteouts and opaque directories offline. There is no
runtime OCI layer stack, new template format, delta export, `freeze` or
`save-template` for this mode. Use the existing flat build workflow to
publish a reusable environment. Full POSIX ACLs, arbitrary xattrs, file
capabilities, SELinux labels and new device nodes are outside v1.

## 3. User-visible contract

The examples describe the proposed API. An operator enables the mode at
deployment level. A caller then opts in per SandFS with a required template.

```http
POST /human/sandfs
Content-Type: application/json

{"agent_id":"agent-123","mode":"overlay-rw","template":"ubuntu:24.04"}
```

| Guest path | Storage | VM switch, cold remount or migration | Change of template |
|---|---|---|---|
| System files such as `/usr`, `/etc`, `/var` | Shared lower and private `rootfs-upper/` | Keep changes | Discard changes |
| `/workspace` | Writable bind of `workspace/` | Keep | Keep |
| `/home/agent` | Writable bind of `home/` | Keep | Reset |
| `/tmp` | Guest tmpfs | Fresh on mount | Fresh on mount |

The gateway derives the Install profile from the record. The existing
`InstallPackages` field selects the same ten ambient guest capabilities as
`flat`, with the same seccomp deny list and `NO_NEW_PRIVS`. Agents cannot
request privileges independently. System packages and language tools in
home disappear on a template change. Files deliberately stored under
`/workspace`, including project-local dependencies, follow workspace policy.

Use the existing [template lifecycle](../docs/reference/human-api.md) endpoints.
For example, an operator can request a change in one call.

```http
POST /human/sandfs/{id}/swap-template
Content-Type: application/json

{"template_ref":"ubuntu:next","home":"reset"}
```

- `detach-template` drains execution and file operations. Detach alone
  does not erase data. `attach-template` applies the change while detached.
  `swap-template` combines these steps.
- For `overlay-rw`, omitted `home` means `reset`. Reject `keep` and `archive`
  before starting a drain. Always enforce the policy again in provisioning.
  A retry against an already committed, matching ref must be idempotent.
- For existing `overlay`, `home=reset` already provides workspace-only
  retention. Its default stays `keep`, and `archive` remains available.
- Refuse capture with explicit errors. Reuse `SANDFS_FREEZE_FLAT_ONLY`
  for freeze and return a mode-specific error for save before asking for a
  freeze that cannot succeed. Preserve the existing authorization checks.
- Refuse deletion of a referenced template with `TEMPLATE_IN_USE`.
  Volume deletion removes all private storage, including the upper.

## 4. Design

### 4.1 Storage and mount layout

```text
Shared volume                            FUSE view             Guest
<VolRoot>/<volume>/                      <alias>/
  rootfs/          host RO lower  ─┐
  rootfs-upper/    private delta  ─┴───► rootfs/       ─────► /mnt/rootfs
    .sandswap-meta version, ref, overrides and internal markers
    .work/         copy-up staging
  workspace/      ─────────────────────► workspace/    ─────► /workspace
  home/           ─────────────────────► home/         ─────► /home/agent
  .template        current template ref
  .sandfs-id       volume identity, epoch and mode
```

The provisioner reuses the overlay layout and creates `rootfs-upper/`
with the volume's setgid group access. It stamps the volume with
`mode=overlay-rw` and initializes the upper for the selected ref. A template
still uses the existing `overlay` ref and layer store. Apply
[`provision.quota_stamp_cmd`](../docs/operations/configuration/sandlot.md)
on creation as for other volumes. The storage backend enforces quotas.
Report volume statistics through `statfs` and propagate storage errors
without a per-instance byte counter or tree scan.

### 4.2 Cold attach, reuse and migration

1. On both exec and file-operation paths, sandlot validates the record,
   volume identity, epoch, path and required template. Call `MountOverlay`
   to ensure the kernel read-only lower at `<volume>/rootfs`. Reuse the
   existing stale-mount recovery and reaper on each node.
2. After releasing the previous tenant, send `OP_SET_FS_OVERLAY` on the
   permanent virtio-fs device. The VMM opens the host lower directly and
   prepares the upper. Require agreement between the selected lower,
   `.template` and upper stamp. A missing lower mount or an inconsistent
   generation fails activation.
3. The router publishes a synthetic `<alias>/rootfs` for the merged view.
   Only `workspace` and `home` go to passthrough under the alias. The raw
   lower, upper and volume control files have no guest-visible path.
4. The warden binds the merged root read-write and then binds workspace
   and home from their own directories. A warm command reuses the mount
   without another activation.
5. On switch-out, use the existing identity-bound teardown and revoke the
   export. A migration must release the previous writer before another node
   opens the same upper and reconstructs its local read-only lower.

### 4.3 Control plane and protocol

| Component | Required change |
|---|---|
| Gateway and sandctl | Accept the new volume mode on create, validate the template and gate, and describe retention on attach and swap. Keep template commands on existing formats. |
| Identity and handlers | Extend record validation, `AllowsPackageInstall`, lifecycle checks and template-use counts in memory and etcd. Keep `MountTemplateRef` for non-flat records. |
| Provisioner | Reuse overlay template lookup, verify stamped ownership before a reset and count both volume modes in `scanTemplateInUse`. Preserve ref-file identity checks. |
| sandlot exec | Extend `validateVolumeMode`. Use the same lower preparation and router activation for mount-only and mount-and-exec. |
| sandvmm and virtiofsd | Add the raw operation, two-layer backend and routing under the existing filter. |
| warden | Validate the mode on both mount requests, retain the authenticated mode field and select the overlay bind sequence with a writable merged root. |

Use raw protocol v1 op **2**, carrying `tag`, `id`, `volume_dir` and `alias`.
The VMM validates the directory against the current allowed root and derives
both fixed child paths itself. No caller-supplied layer list, metadata path,
quota or templates root crosses this interface. Keep the existing warden
frame. Ship both ends together. An unknown op or mode must fail closed
without falling back to a plain volume export.

Prepare the backend outside the filter lock. Inside
[`update_filter_cancellable`](../vmm/virtiofsd/src/server.rs), check cancellation
and the existing reference-count tripwire across both backends. Publish the
filter, alias and backend and revoke old handles and node IDs as one change
under the lock shared with root lookup. A live previous reference blocks
reuse. A cancelled operation cannot publish late. A plain `SET_FS`, including
a clear with an empty list, deactivates the overlay backend. Failed or
uncertain handoffs follow the existing VM destruction path.

### 4.4 File operations

- **Lookup and readdir.** Prefer upper entries. Internal whiteouts hide
  lower names and opaque directories hide lower children. Merge directory
  entries once per name, filter control names, and keep `d_ino` consistent
  with `st_ino`. Hiding a name in readdir alone is insufficient.
- **Copy-up.** For a write-open or size change to a lower file, stage the
  new inode under `.work/`. Use `copy_file_range` with a bounded read/write
  fallback when unsupported or crossing filesystems. Skip the data copy on
  `O_TRUNC`. Publish with an atomic rename, reconcile the whiteout and
  preserve the FUSE node ID and guest inode number. An interrupted copy
  must leave the previous view intact.
- **Ownership and permissions.** Start with the existing `0:0` presentation.
  Use native upper modes where safe. Record guest uid, gid and mode overrides
  in a small per-instance table for operations such as `_apt` ownership and
  `dpkg` mode restoration. Metadata-only changes need no data copy. Keep
  overrides consistent on rename, link, unlink and name reuse. Restrictive
  guest modes must still allow host cleanup without extra capabilities.
  Unsupported `setxattr` returns `EOPNOTSUPP`.
- **Delete and recreate.** Deleting a name with a lower counterpart must
  keep it hidden even after remount. Recreating a deleted directory must
  start empty. Internal markers are private to this format.
- **Rename and link.** Rename upper-only entries directly. Preserve the
  visible subtree on lower-backed directory renames using a validated
  internal redirect or recursive copy-up. Copy up the source before a new
  hardlink and preserve identity for that link. Reject links and renames
  between separate backends with `EXDEV`.

### 4.5 Template change and recovery

The [existing drain](../docs/how-it-works/sandfs.md#5-template-swap-detachattach)
must finish before storage changes. Exec and file requests stay blocked
throughout the transition. Serialize changes to the same detached volume.

1. Verify ownership and mode from the signed volume stamp. Validate the
   target overlay ref and all its layers before touching private data.
   A matching current ref **and** valid upper stamp allow an idempotent
   reply. A ref match alone cannot prove a complete layout.
2. Move the old upper aside, reset home using `HomeReset`, and install an
   empty upper stamped for the new ref. Never move or traverse workspace as
   part of the reset.
3. Atomically replace `.template` **last**. This commits the storage
   change. The gateway updates the record's ref, resource requirements and
   active status together. Reclaim the retired upper outside the guest view.

A failure before the marker change can already have discarded installs.
Leave the record detached. A missing or mismatched upper blocks activation.
Only the provisioner may repair an interrupted reset after checking ownership
and the requested target. A retry after marker publication must finish the
record update without clearing a valid upper again. Never combine one
generation's private state with another generation's lower.

A normal template delete checks both gateway counts and the provisioner's
on-disk scan, including detached volumes. Forced removal must make a cold
attach with missing layers fail closed. Keep cleanup of stale host mounts
in the existing node lifecycle.

### 4.6 Security and durability

- Keep `sandvmm` at uid 987, `CapEff=0` and per-thread `Seccomp=2` with the
  current syscall allow-list. No additional `--sandswap-allowed-root` or
  guest kernel option is needed. The host lower must be read-only even for
  a guest that bypasses normal file permissions.
- Treat the entire upper as untrusted. Anchor accesses to directory file
  descriptors, refuse symlink traversal for control paths and validate
  entry types, lengths, counts and redirect targets. Reject control-name
  mutations through create, unlink, rename and link as well as lookup.
  Never follow guest symlinks during staging cleanup.
- Bound metadata parsing and recovery. Version the format and checksum
  records. An incomplete final record may be discarded after a valid
  prefix. Reject corrupt committed state or a bad template stamp. Compact
  with a temporary file and atomic replacement. Clean up abandoned staging
  files on exclusive activation. Avoid scanning the upper or the base on
  the cold path.
- Retain the [isolation and swap](../docs/how-it-works/isolation-and-swap.md)
  protections, including `nosuid,nodev`, anchored bind targets, masked
  proc, minimal dev, tmpfs and the read-only busybox bind. Keep mandatory
  hardening failures fatal. Verify that warden-created shared devices such
  as `/dev/null` have mode `0666` even under a restrictive umask so
  `_apt` can use them. Track this prerequisite independently.
- Bind a guest-local resolver file read-only onto `/etc/resolv.conf`
  directly. Trying a write first would persist node DNS in the upper.
  Deliver platform credentials per execution and keep them out of all
  persistent directories.

## 5. Alternatives

| Approach | Trade-off |
|---|---|
| Full copy or flat build followed by capture | Useful for published images. A private install still requires materializing a full tree. |
| Reflink or storage snapshot | Would require backend-specific support across the shared storage fleet. |
| Writable host OverlayFS | Would require upper filesystem features outside the [storage contract](../docs/operations/storage.md). |
| Hardlink mirror | Per-volume directory and inode work scales with the template and complicates write isolation. |
| Guest overlay or a second FUSE server | Would change the guest kernel or introduce another hop on the command path. |

## 6. Comparison with the original RFC

The [original RFC and prototype results](https://github.com/ChaoyiHuang/sandswap/blob/c0acc1a6cc7a527a3fa8dcfaebf5ed76df092847/docs/proposals/sandfs-oci-rw-overlay.md)
remain available for reference. The earlier design targeted runtime OCI
stacks and incremental template publication. V1 narrows the implementation
to the shared-storage use case.

| Area | Original prototype | Proposed v1 |
|---|---|---|
| Lower | N OCI layers in virtiofsd, separate layer access | One host read-only overlay under the volume |
| Root and binds | One merged volume root | Merged `rootfs` plus separate workspace and home |
| Metadata | Per-layer `.layer.vstat`, VStatStore snapshot and WAL | Presentation defaults and private overrides |
| Template store | Multi-layer import, delta refs and dependencies | Existing overlay templates and offline import |
| Capture and swap | Incremental export, no workspace-only swap contract | No capture, workspace-only template changes |
| Quotas | Internal accounting and scans | Storage quota hook |
| Activation | Load per-layer and instance state | Open one lower and bounded upper state |

The prototype reported cold swap P50 of 6.4–7.9 ms across one to ten
layers versus 4.6 ms for read-only overlay. Its dirty remount P50 reached
10.8 ms with 1,000 metadata entries. These results motivate measuring
activation separately. All v1 performance and compatibility results remain
to be measured.

## 7. Test plan and acceptance criteria

| Area | Required evidence |
|---|---|
| Component tests | Merged lookup and readdir, copy-up and truncation, whiteouts, opaque directories, rename, hardlinks, override lifetime, stamp checks, interrupted writes and router revocation. |
| Package installs | On Ubuntu run `apt-get update && apt-get install -y jq`, then execute `jq`. Exercise a build toolchain, non-root files, `_apt` and packages requiring unsupported file capabilities. Check `dnf` and `apk` on suitable templates. |
| Persistence | Verify a second SandFS sees an unchanged lower. Remount and migrate the first volume across nodes. Check system files, home, workspace, fresh tmpfs and node-local DNS. Repeat on the targeted shared backends. |
| Template lifecycle | Exercise separate detach/attach and one-shot swap. Verify workspace survives, old OS installs and home tools (`pip --user`, `npm -g`, Cargo, Go) vanish and new base files appear. Check policy refusals, same-ref retries and unchanged `overlay` defaults. |
| Control plane | Exercise both identity stores and the provisioner scan. Verify capture refusals, template pinning, forced removal, quota hook failure, gate disabled and mixed-version rejection. |
| Recovery | Interrupt copy-up, metadata compaction and each reset step. Check staging cleanup, stamp mismatch, retry after marker publication and stale lower recovery. |
| Isolation | Fuzz FUSE operations and metadata parsing. Test planted symlinks, malformed markers, oversized records and redirect loops. Alternate all three modes with outstanding handles and unforgotten inodes. Verify capability, seccomp and path boundaries. |

Run [share-root-gate](../e2e/share-root-gate.sh),
[overlayfs-isolation](../e2e/overlayfs-isolation.sh),
[protocol-version-e2e](../e2e/protocol-version-e2e.sh) and
[seccomp](../e2e/seccomp.sh) alongside the new end-to-end tests.

Use the [agent latency](../e2e/latency-benchmark-aiagent.sh) and
[unmount](../e2e/latency-benchmark-unmount.sh) harnesses on matched hardware,
templates and storage. Compare with read-only `overlay` using both clean
and populated uppers. Record creation latency and bytes, warm and cold
P50/P95, high-churn switch rate, first write versus truncate, large installs,
space and memory use. Warm P95 must remain within measurement noise. Agree
a cold P95 budget with maintainers before enabling by default. The review's
suggested +0.3 ms is a candidate, pending measurement and approval.

## 8. Rollout

1. Document and test `home=reset` on existing `overlay` volumes. Keep the
   existing storage layout and default policy.
2. Ship the new mode behind a deployment gate disabled by default. Upgrade
   the control plane, provisioner, nodes, VMM and warden together. Keep the
   per-SandFS opt-in and test mixed-mode VM reuse.
3. Consider default enablement only after package, migration, isolation,
   fuzz, security review, documentation and latency checks pass. Disabling
   new creation must leave a safe path to drain and delete existing volumes.

## 9. Risks and mitigations

| Risk | Mitigation |
|---|---|
| Large first write or long metadata replay | Skip copying on truncate, bound replay and benchmark dirty volumes separately. |
| Incorrect ownership or package assumptions | Exercise non-root installers and document package limitations. |
| Stale lower or interrupted swap | Check generation agreement, commit the marker last and test recovery on another node. |
| Untrusted state in the VMM | Limit the parser and exposed names, retain the existing syscall policy and test revocation under load. |

## 10. Open questions

- Which encoding, compaction threshold and sync policy bound override replay
  while preserving acknowledged metadata changes on shared storage?
- Should lower directory renames use internal redirects or recursive copy-up?
  How should copy-up treat pre-existing hardlinks to the same lower inode?
- What deployment gate name, cold P95 budget and warm noise threshold should
  the rollout use for each supported backend?
- Which packages and shared storage configurations must pass before release?

Archive-on-swap, runtime OCI support and delta export would require separate
proposals if those needs arise. V1 keeps reset as the only change-of-template
policy for `overlay-rw`.
