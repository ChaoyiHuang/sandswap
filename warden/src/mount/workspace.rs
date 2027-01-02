// Copyright 2026 Chaoyi Huang. All rights reserved.
//
// SPDX-License-Identifier: BUSL-1.1
//
// Use of this software is governed by the Business Source License
// included in the LICENSE file at the root of this repository.
//
// As of the Change Date specified in that file, in accordance with
// the Business Source License, use of this software will be governed
// by the Apache License, Version 2.0.

//! The agent workspace mount: the once-per-VM virtio-fs share, the flat /
//! record-driven mount mode, and the mount_workspace orchestration of the
//! hardening layers.

use anyhow::{anyhow, Context, Result};
use nix::mount::MsFlags;
use slog::{debug, info, Logger};
use std::fs::OpenOptions;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use crate::mount::anchor::RootAnchor;
use crate::mount::MOUNT_POINT;
use crate::mount::boot::{baremount, is_mounted};
use crate::mount::hardening::{
    inject_guest_resolv_conf, overlay_hot_busybox, setup_fresh_tmpfs, setup_masked_proc,
    setup_minimal_dev,
};
use crate::mount::WORKSPACE_DIR;

// ---- Workspace mount for agent sandbox pool ----
// These functions handle mounting/dismounting an agent's persistent workspace
// via virtio-fs native PassthroughFs. The virtio-fs device is created once at
// VM boot and shares the host volumes directory. Agent switching only requires
// a bind mount — no device hotplug, no ext4 mount, no ACPI eject races.
//
// Security: The VMM enforces allowed_dirs filtering at the virtio-fs layer.
// Even if chroot escapes, non-whitelisted agent directories return NotFound.

pub(super) const VIRTIOFS_MOUNT_POINT: &str = "/mnt/volumes";
/// Named refusal token for a mount whose alias is not exported by the
/// CURRENT filter generation (a request that lost the race to a later
/// set-fs). The sandlot classifies this as a superseded generation, not as
/// an uncertain mount state.
pub(crate) const ERR_MOUNT_TARGET_NOT_EXPORTED: &str = "mount_target_not_exported";

/// The alias is one path component: no parent/absolute forms, no control
/// bytes. The VMM applies the same rules before it ever presents the name.
pub(crate) fn validate_export_alias(alias: &str) -> bool {
    !alias.is_empty()
        && alias.len() <= 64
        && alias != "."
        && alias != ".."
        && alias
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}
/// The prov instance's volume-identity stamp file name (masked out of the
/// flat-mode agent tree at mount, unmasked at teardown — see mask_volume_stamp).
pub(crate) const VOLUME_STAMP_NAME: &str = ".sandfs-id";
const VIRTIOFS_TAG: &str = "sandswap";

/// Guest-side hardening flags for the virtio-fs share and every bind mount
/// derived from it (rootfs / workspace / home).
///
/// Why they matter: the FUSE passthrough applies guest-requested mode bits
/// (including setuid/setgid) and mknod verbatim on the host volume, so the
/// share can CARRY hostile bits — and the guest-side presentation is
/// present-as-root, so a planted setuid file would nominally be setuid-ROOT.
/// These flags make such bits inert at guest exec/device-open time. They are
/// the SECOND layer: the primary exec-time guarantee is the pre_exec
/// PR_SET_NO_NEW_PRIVS (the kernel checks bprm->no_new_privs before it ever
/// consults the mount suid flags), which blocks both suid and file
/// capabilities across execve for the whole child tree. The mount flags
/// exist so that no future non-NNP exec path re-opens the door.
///
/// Zero datapath cost: per-mount flags are consulted only at execve and
/// device-node open decision points — never on the lookup/read/write FUSE
/// path — and the binds are the same single mount(2) call with a different
/// flags word (verified by the root-gated share_mounts flags test).
pub(crate) fn share_harden_flags() -> MsFlags {
    MsFlags::MS_NOSUID | MsFlags::MS_NODEV
}

// ── Workspace ext4 image mounted through a guest loop device ──
#[repr(C)]
#[derive(Copy, Clone)]
struct LoopInfo64 {
    lo_device: u64,
    lo_inode: u64,
    lo_rdevice: u64,
    lo_offset: u64,
    lo_sizelimit: u64,
    lo_number: u32,
    lo_encrypt_type: u32,
    lo_encrypt_key_size: u32,
    lo_flags: u32,
    lo_file_name: [u8; 64],
    lo_crypt_name: [u8; 64],
    lo_encrypt_key: [u8; 32],
    lo_init: [u64; 2],
}

#[repr(C)]
#[derive(Copy, Clone)]
struct LoopConfig {
    fd: u32,
    block_size: u32,
    info: LoopInfo64,
    reserved: [u64; 8],
}

nix::ioctl_none_bad!(loop_ctl_get_free, 0x4C82);
nix::ioctl_write_ptr_bad!(loop_configure, 0x4C0A, LoopConfig);
nix::ioctl_write_int_bad!(loop_clr_fd, 0x4C01);

lazy_static::lazy_static! {
    static ref IMAGE_LOOPS: Mutex<Vec<i32>> = Mutex::new(Vec::new());
    static ref IMAGE_TARGETS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    // LOOP_CTL_GET_FREE + LOOP_CONFIGURE must be atomic: two mounts racing
    // for the same free loop number make the loser fail EBUSY. The ext4
    // mount(2) itself runs outside this lock (and may run concurrently).
    static ref LOOP_ALLOC: Mutex<()> = Mutex::new(());
}

const IMAGE_MOUNT_OPTS: &str = "";

// Tracks whether any image write may be pending since the last successful
// syncfs. Monotonic generations keep concurrent exec/file operations safe:
// a sync covers the generation observed before it starts; an operation that
// completes during the sync bumps the dirty generation so a later unmount
// still flushes it.
static IMAGE_DIRTY_GEN: AtomicU64 = AtomicU64::new(0);
static IMAGE_SYNCED_GEN: AtomicU64 = AtomicU64::new(0);

/// Record that an image may have been modified (a short command skipped its
/// inline flush, a file API write completed, or a background exec started).
pub(crate) fn mark_images_dirty() {
    IMAGE_DIRTY_GEN.fetch_add(1, Ordering::SeqCst);
}

/// Whether unsynced image writes may exist.
pub(crate) fn images_need_sync() -> bool {
    IMAGE_DIRTY_GEN.load(Ordering::SeqCst) != IMAGE_SYNCED_GEN.load(Ordering::SeqCst)
}

fn reset_image_sync_state() {
    IMAGE_DIRTY_GEN.store(0, Ordering::SeqCst);
    IMAGE_SYNCED_GEN.store(0, Ordering::SeqCst);
}

/// Commands shorter than this defer the image durability flush to unmount.
/// A short source-file read/write command (1-2 ms) must not absorb a host
/// fsync (a few ms), while a bulk command (archive extract, dependency
/// install, tree walk over many files) is long enough to amortize it. Ten
/// milliseconds keeps source edits out of the sync path while letting
/// medium and large file operations flush before returning. The threshold is
/// on the measured child execution elapsed time, before any flush work starts.
const IMAGE_SYNC_MIN_EXEC_MS: u128 = 10;

/// Whether a command that took `exec_ms` should synchronously flush image
/// writes before its response. Pure policy predicate (unit tested).
pub(crate) fn should_sync_images_after_command(exec_ms: u128) -> bool {
    exec_ms >= IMAGE_SYNC_MIN_EXEC_MS
}

fn mount_volume_image(
    alias: &str,
    image_name: &str,
    target: &str,
    logger: &Logger,
) -> Result<bool> {
    let t0 = Instant::now();
    let image_path = format!("{}/{}/{}", VIRTIOFS_MOUNT_POINT, alias, image_name);
    let image = match OpenOptions::new().read(true).write(true).open(&image_path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e).with_context(|| format!("open image {}", image_path)),
    };
    let t_open = t0.elapsed().as_micros();
    mount_image_from_file(&image, image_name, target, logger, t0, t_open)?;
    Ok(true)
}

/// Configure the loop device and mount `target` ext4 over a pre-opened image
/// fd. Shared by the eager workspace mount and the lazy home-image daemon.
pub(super) fn mount_image_from_file(
    image: &std::fs::File,
    image_name: &str,
    target: &str,
    logger: &Logger,
    t0: Instant,
    t_open: u128,
) -> Result<()> {
    let (num, loop_dev) = {
        let _alloc = LOOP_ALLOC.lock().unwrap();
        let ctl = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/loop-control")
            .context("open /dev/loop-control")?;
        let num = unsafe { loop_ctl_get_free(ctl.as_raw_fd()) }
            .context("LOOP_CTL_GET_FREE")?;
        let loop_dev = format!("/dev/loop{}", num);
        let loop_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&loop_dev)
            .with_context(|| format!("open {}", loop_dev))?;
        let mut cfg: LoopConfig = unsafe { std::mem::zeroed() };
        cfg.fd = image.as_raw_fd() as u32;
        cfg.block_size = 4096;
        let res = unsafe { loop_configure(loop_file.as_raw_fd(), &cfg as *const LoopConfig) };
        if let Err(e) = res {
            return Err(anyhow!("LOOP_CONFIGURE {} failed: {}", loop_dev, e));
        }
        (num, loop_dev)
    };
    let t_loop = t0.elapsed().as_micros();
    if let Err(e) = baremount(
        Path::new(&loop_dev),
        Path::new(target),
        "ext4",
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOATIME,
        IMAGE_MOUNT_OPTS,
        logger,
    ) {
        let lo = OpenOptions::new().read(true).write(true).open(&loop_dev).ok();
        if let Some(lo) = lo {
            let _ = unsafe { loop_clr_fd(lo.as_raw_fd(), 0) };
        }
        return Err(e).with_context(|| format!("mount ext4 {} on {}", loop_dev, target));
    }
    let t_mount = t0.elapsed().as_micros();
    IMAGE_LOOPS.lock().unwrap().push(num);
    IMAGE_TARGETS.lock().unwrap().push(target.to_string());
    debug!(logger, "image mounted: {} via {} ({}) open={}µs loop={}µs mount={}µs total={}µs opts={:?}",
        target, loop_dev, image_name, t_open, t_loop.saturating_sub(t_open), t_mount.saturating_sub(t_loop), t_mount, IMAGE_MOUNT_OPTS);
    Ok(())
}

fn mount_workspace_image(alias: &str, mount_point: &str, logger: &Logger) -> Result<bool> {
    let target = format!("{}/workspace", mount_point);
    mount_volume_image(alias, "workspace.img", &target, logger)
}

/// Flush the command's writes on every mounted image filesystem to the host
/// (ext4 syncfs: dirty pages + journal commit + barrier flush -> loop FLUSH
/// -> FUSE_FSYNC -> host fsync). No-op when no image mounts are active
/// (directory-mode fallback keeps its existing semantics).
pub(crate) fn sync_workspace_images() -> Result<()> {
    let dirty_gen = IMAGE_DIRTY_GEN.load(Ordering::SeqCst);
    let targets: Vec<String> = IMAGE_TARGETS.lock().unwrap().clone();
    for target in targets {
        let c = std::ffi::CString::new(target.as_str())
            .with_context(|| format!("syncfs path {:?} contains NUL", target))?;
        let fd = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(anyhow!(
                "open {} for syncfs: {}",
                target,
                std::io::Error::last_os_error()
            ));
        }
        let res = unsafe { libc::syncfs(fd) };
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        if res < 0 {
            return Err(anyhow!("syncfs {}: {}", target, err));
        }
    }
    IMAGE_SYNCED_GEN.fetch_max(dirty_gen, Ordering::SeqCst);
    Ok(())
}

/// Tear down every image loop after the matching ext4 mounts were unmounted.
pub(crate) fn detach_workspace_image(logger: &Logger) -> Result<()> {
    IMAGE_TARGETS.lock().unwrap().clear();
    reset_image_sync_state();
    let loops: Vec<i32> = {
        let mut g = IMAGE_LOOPS.lock().unwrap();
        std::mem::take(&mut *g)
    };
    for num in loops {
        let loop_dev = format!("/dev/loop{}", num);
        if let Ok(lo) = OpenOptions::new().read(true).write(true).open(&loop_dev) {
            unsafe { loop_clr_fd(lo.as_raw_fd(), 0) }
                .map_err(|e| anyhow!("LOOP_CLR_FD {} failed: {}", loop_dev, e))?;
        }
        debug!(logger, "image detached: {}", loop_dev);
    }
    Ok(())
}

/// Set once the virtio-fs share is mounted; the mount persists for the whole
/// VM lifetime, so later attaches pay one atomic load instead of a
/// /proc/mounts scan. Invariant: anything that unmounts /mnt/volumes must
/// clear this flag. Verification below uses /proc/mounts only — statfs(2) on
/// the mounted path is forwarded to the FUSE daemon, a guest→host round trip.
static VIRTIOFS_MOUNTED: AtomicBool = AtomicBool::new(false);

// ── FUSE-op accounting ────────────────────────────────────────────────────
// Counts every guest→host round trip the mount path pays on the virtio-fs
// share (opens/lstats/creates/removes of volume-tree paths). After each
// unmount's drop_caches every one of these is a COLD FUSE lookup — the
// per-mount cost is (op count) x (cold lookup latency), so the COUNT is the
// latency budget. The steps line prints it as fuse_ops=N; a unit test pins
// the budget so a future hardening pass cannot silently double the walks
// (a silently doubled walk is exactly what regressed cold P95 11.9→32ms
// once).
// Gated by the same debug flag as the steps line: one relaxed load + branch
// per op site when off, no allocation, nothing on the exec path.
static FUSE_OPS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static FUSE_COUNTING: AtomicBool = AtomicBool::new(false);

#[inline]
pub(crate) fn note_fuse_op() {
    if FUSE_COUNTING.load(Ordering::Relaxed) {
        FUSE_OPS.fetch_add(1, Ordering::Relaxed);
    }
}

/// Begin/reset op accounting for one mount (only when the debug trace is on).
pub(crate) fn fuse_ops_begin() {
    if crate::logging::debug_trace_enabled() {
        FUSE_OPS.store(0, Ordering::Relaxed);
        FUSE_COUNTING.store(true, Ordering::Relaxed);
    }
}

/// Stop accounting and return this mount's op count (0 when never enabled).
pub(crate) fn fuse_ops_end() -> usize {
    FUSE_COUNTING.store(false, Ordering::Relaxed);
    FUSE_OPS.load(Ordering::Relaxed)
}

/// Ensure the virtio-fs shared volume directory is mounted (once per VM lifetime).
pub(crate) fn ensure_virtiofs_mounted(logger: &Logger) -> Result<()> {
    if VIRTIOFS_MOUNTED.load(Ordering::Relaxed) {
        return Ok(());
    }
    if !is_mounted(VIRTIOFS_MOUNT_POINT)? {
        std::fs::create_dir_all(VIRTIOFS_MOUNT_POINT).context("create virtio-fs mount point")?;
        // Dedicated-identity note: the virtiofs server (in sandvmm) presents
        // ownership to the guest as root:root (passthrough::present_guest_
        // ownership) — host service-identity uids would mean nothing to the
        // single-user, root-only guest and its kernel would deny traversal
        // before any request reaches the daemon. Real enforcement stays
        // host-side with the daemon's own credentials; the guest never sees
        // a uid it could leverage.
        baremount(
            Path::new(VIRTIOFS_TAG),
            Path::new(VIRTIOFS_MOUNT_POINT),
            "virtiofs",
            share_harden_flags(),
            "",
            logger,
        )
        .context("mount virtio-fs sandswap tag")?;
        info!(logger, "virtio-fs mounted at {}", VIRTIOFS_MOUNT_POINT);
    }
    VIRTIOFS_MOUNTED.store(true, Ordering::Relaxed);
    Ok(())
}

/// Open the volume anchor for THIS generation's alias. This is both the
/// probe (a superseded alias is not exported, so the open fails ENOENT) and
/// the anchor the subsequent mount binds from — one FUSE lookup, no extra
/// round trip. Failures are expected on the stale-generation path, so the
/// anchor open is quiet; the caller turns them into a named refusal.
pub(crate) fn open_volume_anchor(logger: &Logger, alias: &str) -> Result<RootAnchor> {
    ensure_virtiofs_mounted(logger)?;
    if !validate_export_alias(alias) {
        return Err(anyhow!(
            "invalid export alias {alias:?}: one component of [A-Za-z0-9._-], 1..=64 bytes, not . or .."
        ));
    }
    let virtio_base = format!("{}/{}", VIRTIOFS_MOUNT_POINT, alias);
    RootAnchor::open_quiet(&virtio_base, logger).ok_or_else(|| {
        anyhow!(
            "{}: export alias {alias:?} is not exported by the current filter generation",
            ERR_MOUNT_TARGET_NOT_EXPORTED
        )
    })
}

/// Bind-mount an agent's directory as the workspace rootfs.
///
/// `vol` is the anchor opened by `open_volume_anchor` for this request's
/// generation alias; the caller holds the mount gate across both. The VMM has
/// already made that alias the only root entry, so the anchor cannot name a
/// different tenant's directory.
///
/// Two mount modes, selected by the identity record:
///
/// **Overlay mode** (the identity record says overlay — template-based SandFS;
/// the bind source is the host overlay mounted at `<volume>/rootfs`):
///   1. bind mount /mnt/volumes/<alias>/rootfs → /mnt/rootfs (read-only overlay)
///   2. bind mount /mnt/volumes/<alias>/workspace → /mnt/rootfs/workspace (writable)
///   3. bind mount /mnt/volumes/<alias>/home → /mnt/rootfs/home/agent (writable)
///   4. tmpfs at /mnt/rootfs/tmp (local, not shared across nodes)
///   5. Hardening (busybox hot-bind, masked proc, minimal dev, resolv.conf) —
///      the first three are FATAL on failure
///
/// **Bind-mount mode** (the identity record says flat — default/template-seeded
/// SandFS):
///   1. bind mount /mnt/volumes/<alias> → /mnt/rootfs (read-write, flat directory)
///   2. Hardening (busybox hot-bind, masked proc, minimal dev, resolv.conf) —
///      the first three are FATAL on failure
///
/// This is called after the VMM has set `allowed_dirs` to only include this
/// generation's directory, so the virtio-fs layer only exposes one agent at a
/// time.
/// (overlay view, rootfs bind read-only) for an identity-record volume mode.
/// Unknown modes fail closed: the mount mode is a control-plane decision, and
/// a typo must never silently pick one of the layouts.
fn volume_mode_shape(mode: &str) -> Result<(bool, bool)> {
    match mode {
        "flat" => Ok((false, false)),
        "overlay" => Ok((true, true)),
        "overlay-rw" => Ok((true, false)),
        other => Err(anyhow!(
            "invalid volume mode {:?}: the mount mode must come from the identity record (flat/overlay/overlay-rw)",
            other
        )),
    }
}

#[cfg(test)]
mod volume_mode_shape_tests {
    use super::volume_mode_shape;

    #[test]
    fn flat_and_overlay_keep_their_existing_shape() {
        assert_eq!(volume_mode_shape("flat").unwrap(), (false, false));
        assert_eq!(volume_mode_shape("overlay").unwrap(), (true, true));
    }

    #[test]
    fn overlay_rw_is_writable_overlay() {
        assert_eq!(volume_mode_shape("overlay-rw").unwrap(), (true, false));
    }

    #[test]
    fn unknown_mode_fails_closed() {
        assert!(volume_mode_shape("overlay-rw ").is_err());
        assert!(volume_mode_shape("").is_err());
        assert!(volume_mode_shape("writable").is_err());
    }

    #[test]
    fn short_commands_defer_image_sync_long_commands_absorb_it() {
        use super::should_sync_images_after_command as sync;
        assert!(!sync(0));
        assert!(!sync(1));
        assert!(!sync(2));
        assert!(!sync(9));
        assert!(sync(10));
        assert!(sync(50));
        assert!(sync(187));
    }

    #[test]
    fn image_dirty_generation_tracks_sync_state() {
        use super::{images_need_sync, mark_images_dirty, reset_image_sync_state, sync_workspace_images};
        reset_image_sync_state();
        assert!(!images_need_sync());
        mark_images_dirty();
        assert!(images_need_sync());
        sync_workspace_images().unwrap();
        assert!(!images_need_sync());
        mark_images_dirty();
        assert!(images_need_sync());
        reset_image_sync_state();
        assert!(!images_need_sync());
    }
}

pub async fn mount_workspace(
    logger: &Logger,
    vol: RootAnchor,
    alias: &str,
    mount_point: &str,
    volume_mode: &str, // identity record's mode: "flat" | "overlay" | "overlay-rw"
    known_clean: bool, // /mnt/rootfs provably carries no leftover child mounts
) -> Result<()> {
    // debug level: printed at op START, so its console drain runs concurrently
    // with the mount AND the first exec behind it — the worst placement for a
    // hot-path line.
    debug!(
        logger,
        "mount_workspace: alias={} mnt={}", alias, mount_point
    );

    // Per-step timing (µs) — one summary line per mount, same style as
    // "mount_and_exec done (mount=…)" in raw_server. Sub-steps that traverse
    // virtio-fs (stat/mkdir/write) cost a FUSE round trip each; this line is
    // how their share is attributed. GATED on the debug level BEFORE any of
    // the instrumentation runs: the step vector and its formatted string are
    // eager locals, so without the gate every mount paid ~a dozen allocations
    // plus formatting for a line the default level discards (the same
    // doctrine as the per-op log lines themselves).
    let trace = crate::logging::debug_trace_enabled();
    let mut steps: Vec<(&'static str, u128)> = Vec::new();
    let mut step_t = Instant::now();
    // Record one step's elapsed µs and re-arm the anchor. With tracing off
    // this is one bool check + one Instant::now() — no allocation, no growth.
    macro_rules! step {
        ($name:literal) => {{
            if trace {
                steps.push(($name, step_t.elapsed().as_micros()));
            }
            step_t = Instant::now();
        }};
    }

    // The volume is reached through this generation's ALIAS, never its real
    // (seed-derived, secret) directory name. The alias is the capability the
    // VMM's filter currently exports; a request carrying a superseded
    // generation's alias failed at open_volume_anchor, before this function.

    // Mount mode is the IDENTITY RECORD's, carried on the wire by the
    // gateway/sandlot. Never probe the volume's on-disk layout: a flat
    // volume is agent-writable, and a planted `rootfs/` directory must not
    // be able to flip the mount into overlay semantics (which would drop the
    // bind's read-only intent and skip the flat-mode stamp cover). Unknown
    // modes fail closed.
    let (overlay_mode, rootfs_read_only) = volume_mode_shape(volume_mode)?;
    step!("mode_record");

    std::fs::create_dir_all(mount_point).context("create mount point")?;
    step!("mkdir_mp");

    if overlay_mode {
        // ── Overlay and overlay-rw: overlay view + writable workspace/home ──

        // 1. Bind mount the overlay rootfs → /mnt/rootfs. The read-only-ness
        //    comes from the HOST-side overlay mount (MS_RDONLY there; writes
        //    return EROFS through virtiofsd) — the kernel drops MS_RDONLY
        //    passed in the same call as MS_BIND (share_bind_flags_land_in_
        //    mountinfo pins that). The source fd pins the inode: mount(2) sees
        //    /proc/self/fd/N and cannot re-resolve a swapped path.
        let rootfs_src = vol.open_dir_strict("rootfs", logger)?;
        let mut rootfs_flags = MsFlags::MS_BIND | share_harden_flags();
        if rootfs_read_only {
            // overlay: the host-side read-only overlay mount enforces EROFS.
            // overlay-rw: the writable view is served by sandvmm; bind it rw
            // so system-path writes reach the per-SandFS upper.
            rootfs_flags |= MsFlags::MS_RDONLY;
        }
        baremount(
            Path::new(&format!("/proc/self/fd/{}", rootfs_src.as_raw_fd())),
            Path::new(mount_point),
            "none",
            rootfs_flags,
            "",
            logger,
        )
        .context("bind mount overlay rootfs")?;
        drop(rootfs_src);
        step!("bind_rootfs");

        let root = RootAnchor::open(mount_point, logger)
            .ok_or_else(|| anyhow!("mounted rootfs {} could not be anchored", mount_point))?;

        // 2. Writable workspace/home images. workspace.img is mounted
        //    eagerly (every exec chdir's into /workspace); home.img mounts
        //    lazily on the first agent access through a direct autofs trigger,
        //    so workspace-only commands pay one ext4 mount instead of two.
        //    Missing images fall back to the original volume-dir binds.
        let ws_img = mount_workspace_image(alias, mount_point, logger)?;
        if ws_img {
            step!("image_workspace");
        } else {
            let workspace_src = vol.open_dir_strict("workspace", logger)?;
            let (ws_target_fd, _ws_keep) = root
                .open_dir("workspace", logger)
                .ok_or_else(|| anyhow!("workspace mount target could not be secured"))?;
            baremount(
                Path::new(&format!("/proc/self/fd/{}", workspace_src.as_raw_fd())),
                Path::new(&ws_target_fd),
                "none",
                MsFlags::MS_BIND | share_harden_flags(),
                "",
                logger,
            )
            .context("bind mount writable workspace")?;
            drop(workspace_src);
            step!("bind_workspace");
        }

        let hm_img = super::lazy_home::start(alias, mount_point, logger)?;
        if hm_img {
            step!("image_home");
        } else {
            // Nested targets chain anchors (home → agent): the single-component
            // API has no way to pass "home/agent".
            let home_src = vol.open_dir_strict("home", logger)?;
            let home_parent = root
                .open_dir("home", logger)
                .ok_or_else(|| anyhow!("home mount parent could not be secured"))?;
            let home_anchor = RootAnchor { fd: home_parent.1 };
            let (hm_target_fd, _hm_keep) = home_anchor
                .open_dir("agent", logger)
                .ok_or_else(|| anyhow!("home mount target could not be secured"))?;
            baremount(
                Path::new(&format!("/proc/self/fd/{}", home_src.as_raw_fd())),
                Path::new(&hm_target_fd),
                "none",
                MsFlags::MS_BIND | share_harden_flags(),
                "",
                logger,
            )
            .context("bind mount writable home")?;
            drop(home_src);
            step!("bind_home");
        }

        // 4. Fresh tmpfs at /tmp (local, not shared across nodes)
        setup_fresh_tmpfs(&root, "tmp", "mode=1777", logger, known_clean);
        step!("tmpfs_tmp");

        // 5. Hardening (targets anchored on the mounted rootfs). Each of these
        //    is FATAL on failure: a hot bind that cannot be proven read-only,
        //    a masked /proc that cannot be installed (or remounted read-only)
        //    and an unsecurable minimal-dev target all mean the isolation
        //    layers are incomplete — the mount is refused, never degraded.
        overlay_hot_busybox(&root, logger)?;
        step!("busybox");
        setup_masked_proc(&root, logger, known_clean)?;
        step!("masked_proc");
        setup_minimal_dev(&root, logger, known_clean)?;
        step!("minimal_dev");
        inject_guest_resolv_conf(&root, logger, !rootfs_read_only).await;
        step!("resolv");
    } else {
        // ── Bind-mount mode: whole directory is the rootfs ──
        // The source is the anchor fd itself (nothing to re-resolve).
        baremount(
            Path::new(&vol.fd_path()),
            Path::new(mount_point),
            "none",
            MsFlags::MS_BIND | share_harden_flags(),
            "",
            logger,
        )
        .context("bind mount workspace")?;
        step!("bind_rootfs");

        let root = RootAnchor::open(mount_point, logger)
            .ok_or_else(|| anyhow!("mounted rootfs {} could not be anchored", mount_point))?;

        // Experiment: if the volume carries workspace.img, mount it over
        // /workspace via a guest loop device + ext4.
        if mount_workspace_image(alias, mount_point, logger)? {
            step!("image_mount");
        }

        // Hardening (targets anchored on the mounted rootfs; same fatal
        // classes as the overlay branch).
        overlay_hot_busybox(&root, logger)?;
        step!("busybox");
        setup_masked_proc(&root, logger, known_clean)?;
        step!("masked_proc");
        setup_minimal_dev(&root, logger, known_clean)?;
        step!("minimal_dev");
        mask_volume_stamp(&root, logger, known_clean)?;
        step!("stamp_mask");
        inject_guest_resolv_conf(&root, logger, false).await;
        step!("resolv");
    }

    // Explicit first-exec warm-up. The first execve after this mount walks
    // paths no mount step touched: the /bin/sh symlink (lookup + readlink —
    // overlay_hot_busybox only resolves .../bin/busybox) and the chdir
    // target /workspace. Each miss is a cold virtio-fs FUSE round trip
    // landing INSIDE the first exec's fork/chroot/execve, where it is worth
    // measurably more than the same lookups cost here (they also warm the
    // guest dcache for every later exec of this attach). Best-effort: a
    // template without /bin/sh or /workspace loses nothing.
    note_fuse_op();
    let _ = std::fs::read_link(format!("{}/bin/sh", mount_point));
    note_fuse_op();
    let _ = std::fs::metadata(format!("{}{}", mount_point, WORKSPACE_DIR));
    step!("warmup");
    // Read the anchor once more so the macro's final re-arm is not a dead
    // assignment (the last step has no successor to measure).
    let _ = step_t;

    // debug level, NOT info: this line is ~130 chars on the emulated serial
    // UART (~83µs/char) — at info it measurably slows the very
    // path it profiles (the async drain thread contends for the 2 vCPUs with
    // the first exec after the mount). Enabled only for targeted profiling;
    // the payload construction is skipped entirely when debug is off (see the
    // `trace` gate above).
    if trace {
        let fuse_ops = fuse_ops_end();
        let steps_fmt = steps
            .iter()
            .map(|(n, us)| format!("{}={}µs", n, us))
            .collect::<Vec<_>>()
            .join(" ");
        debug!(logger, "mount steps: fuse_ops={} {}", fuse_ops, steps_fmt);
    } else {
        fuse_ops_end();
    }

    if overlay_mode {
        debug!(
            logger,
            "workspace mounted: alias={} (ro overlay + rw workspace + rw home)", alias
        );
    } else {
        debug!(logger, "workspace mounted: alias={} (bind mount)", alias);
    }
    Ok(())
}


/// Mask the storage plane's `.sandfs-id` stamp out of the agent's tree (FLAT mode
/// only: there the volume root IS the chroot root, so the stamp — carrying
/// the sandfs id, the seed generation and its HMAC — is ambient agent-readable
/// data, and ambient strings leak to third-party LLMs wholesale. The id is
/// the tenant's own, but nothing inside the sandbox needs it). A read-only
/// /dev/null cover: reads return EOF, writes fail EROFS, and the entry
/// cannot be unlinked or renamed over (it is a mountpoint). OVERLAY mode
/// needs no mask: the volume root is outside the chroot entirely.
/// Non-regular planted entries are simply not covered (open_file refuses
/// them; a planted link/FIFO is the agent's own file, harmless).
///
/// FAIL-CLOSED: if a real stamp exists and covering it fails, the mount is
/// refused. The leaked fields are the tenant's own (id, seed generation,
/// HMAC), not another tenant's, but "secret material never enters the guest"
/// is a contract; a mount that cannot honour it must not proceed.
fn mask_volume_stamp(root: &RootAnchor, logger: &Logger, clean: bool) -> anyhow::Result<()> {
    let mp = format!("{}/{}", MOUNT_POINT, VOLUME_STAMP_NAME);
    if !clean {
        // Mount-path defensive probe (dirty/partial prior state): its own
        // snapshot — one read, the same shape the per-probe read had.
        let mut mounts = crate::mount::hardening::MountSet::defensive(Some(logger));
        crate::mount::hardening::umount_verified(&mp, Some(logger), &mut mounts);
    }
    let Some(target) = root.open_file(VOLUME_STAMP_NAME, false, logger) else {
        return Ok(()); // absent (no stamp yet) or planted non-regular — nothing to cover
    };
    let bound = crate::mount::hardening::bind_ro_fd("/dev/null", &target, &mp, logger);
    drop(target);
    if let Err(e) = bound {
        return Err(anyhow!(
            "stamp mask: covering {} failed: {e} — refusing the mount rather than exposing the volume stamp",
            VOLUME_STAMP_NAME
        ));
    }
    Ok(())
}
