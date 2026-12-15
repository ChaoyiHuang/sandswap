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

//! Sandswap two-layer writable upper overlay (`overlay-rw`).
//!
//! The read-only lower view is the host's existing read-only OverlayFS mount
//! at `<volume>/rootfs`; the upper is the per-SandFS `<volume>/rootfs-upper`
//! directory. This module implements the merged view in the FUSE server:
//!
//! * `SandswapFs` is the FUSE entry point. It routes everything except the
//!   virtual `rootfs` subtree to the existing hardened `PassthroughFs` (the
//!   volume share), and routes the `rootfs` subtree to `Overlay`.
//! * `Overlay` keeps its own inode/handle tables over the two host
//!   directories and implements copy-up, whiteouts, opaque directories and
//!   the virtual metadata overrides that let `apt`/`dpkg` run as guest root
//!   while the FUSE daemon stays at zero capabilities.
//!
//! Security notes:
//! * Every host path is resolved with `oslib::do_open_relative_to`
//!   (`openat2(RESOLVE_IN_ROOT)`) from a pinned root descriptor, so absolute
//!   symlinks and `..` stay inside the lower/upper tree.
//! * Names reaching this module are `Name` values (one validated component).
//! * The upper tree is parsed as untrusted input: internal names are hidden,
//!   the metadata store ignores only a torn final WAL frame, and no host file
//!   is ever chowned or gets a host setuid bit from a guest request.
//! * Ownership/mode are presented virtually (uid/gid 0:0 by default, with
//!   per-path overrides). Host files stay owned by the FUSE daemon.

use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::filesystem::{
    Context, DirEntry, DirectoryIterator, Entry, Extensions, FileSystem, FilterEntry,
    FsOptions, GetxattrReply, ListxattrReply, Name, OpenOptions, SetattrValid, SetxattrFlags,
    ROOT_ID,
};
use crate::oslib;
use crate::passthrough::PassthroughFs;

/// Public inode/handle namespace marker for overlay objects. The inner
/// passthrough allocates small sequential ids, so bit 40 is free.
const OVL_BIT: u64 = 1 << 40;
/// Overlay inode and handle allocators are process-wide and monotonic: a
/// revoked tenant's nodeids/handles must never alias a later tenant's
/// objects on a reused VM (FUSE inode/generation uniqueness contract).
static NEXT_OVL_INO_LOCAL: AtomicU64 = AtomicU64::new(1);
static NEXT_OVL_HANDLE_LOCAL: AtomicU64 = AtomicU64::new(1);

fn alloc_ovl_ino() -> u64 {
    OVL_BIT | NEXT_OVL_INO_LOCAL.fetch_add(1, Ordering::Relaxed)
}

fn alloc_ovl_handle_local() -> u64 {
    NEXT_OVL_HANDLE_LOCAL.fetch_add(1, Ordering::Relaxed)
}

const ATTR_TIMEOUT: Duration = Duration::from_secs(1);
const VIRTUAL_DEV: u64 = 0x5353_0001;

fn synthetic_statfs() -> libc::statvfs64 {
    // Match PassthroughFs::statfs: the backing filesystem's real
    // capacity/free-space counters are host-wide and cross-tenant visible.
    let mut out: libc::statvfs64 = unsafe { std::mem::zeroed() };
    out.f_bsize = 4096;
    out.f_frsize = 4096;
    out.f_blocks = 1 << 28; // 1 TiB at 4 KiB
    out.f_bfree = 1 << 27; // 512 GiB
    out.f_bavail = 1 << 27;
    out.f_files = 0;
    out.f_ffree = 0;
    out.f_favail = 0;
    out.f_namemax = 255;
    out
}
const META_NAME: &[u8] = b".sandswap-meta";
const META_TMP_NAME: &[u8] = b".sandswap-meta.tmp";
/// The one binary metadata format (pre-production, so no migration path is
/// kept): a fixed header, a compacted snapshot of the live override table,
/// then CRC-framed append WAL records. Cold activation reads and replays the
/// file without compacting it; compaction is only a write-path operation.
const META_MAGIC: &[u8; 8] = b"SSWMETA1";
const META_HEADER_LEN: usize = 28;
const STAMP_NAME: &[u8] = b".sandswap-template";
const OPAQUE_NAME: &[u8] = b".sandswap-opaque";
const WH_PREFIX: &[u8] = b".wh.";
const TMP_PREFIX: &[u8] = b".sandswap-tmp-";
/// Hard cap on the live snapshot region. The cold load cost is bounded by
/// this plus `MAX_WAL_BYTES` plus at most one WAL frame.
const MAX_SNAPSHOT_BYTES: u64 = 8 << 20;
/// Compact once the WAL has grown by this many bytes since the snapshot.
/// WAL growth alone triggers compaction; a large snapshot never does.
const MAX_WAL_BYTES: u64 = 2 << 20;
/// Hard bound on the live override table (paths). Beyond it the overlay stops
/// persisting new metadata (xattr sets fail ENOSPC, mode/owner records are
/// skipped) so a hostile create/chmod storm cannot grow the daemon heap
/// without bound. The tenant's storage quota remains the primary limit.
const MAX_META_ENTRIES: usize = 65_536;
const MAX_XATTR_NAME: usize = 255;
const MAX_XATTR_VALUE: usize = 64 << 10;
/// Aggregate cap over virtual xattrs and masked-lower-xattr names, including
/// their encoded name/value bytes and length prefixes.
const MAX_XATTR_BYTES: usize = 4 << 20;
const MAX_PATH_LEN: usize = 4096;
/// Upper bound for one binary WAL payload (largest legal xattr value plus
/// path/name/length overhead).
const MAX_META_RECORD_BYTES: usize = 256 << 10;
/// Bounded cold-read cap for the whole metadata file.
const MAX_META_FILE_BYTES: u64 = (META_HEADER_LEN as u64)
    + MAX_SNAPSHOT_BYTES
    + MAX_WAL_BYTES
    + MAX_META_RECORD_BYTES as u64
    + 64;

fn enoent() -> io::Error {
    io::Error::from_raw_os_error(libc::ENOENT)
}
fn eisdir() -> io::Error {
    io::Error::from_raw_os_error(libc::EISDIR)
}
fn enotdir() -> io::Error {
    io::Error::from_raw_os_error(libc::ENOTDIR)
}
fn eopnotsupp() -> io::Error {
    io::Error::from_raw_os_error(libc::EOPNOTSUPP)
}
fn enodata() -> io::Error {
    io::Error::from_raw_os_error(libc::ENODATA)
}
fn enosys() -> io::Error {
    io::Error::from_raw_os_error(libc::ENOSYS)
}
fn einval() -> io::Error {
    io::Error::from_raw_os_error(libc::EINVAL)
}
fn exdev() -> io::Error {
    io::Error::from_raw_os_error(libc::EXDEV)
}

fn is_internal_name(name: &[u8]) -> bool {
    name == META_NAME
        || name == META_TMP_NAME
        || name == STAMP_NAME
        || name == OPAQUE_NAME
        || name.starts_with(WH_PREFIX)
        || name.starts_with(TMP_PREFIX)
}

/// Entries at the volume root that are storage-plane state, not guest
/// content. Keep lookup, mutation denial, and directory filtering aligned.
fn is_hidden_volume_entry(name: &[u8]) -> bool {
    is_internal_name(name)
        || name == b"rootfs-upper"
        || name.starts_with(b".rootfs-upper")
        || name.starts_with(b"..rootfs-upper")
        || name == b".template"
        || name == b".sandfs-id"
        || name.starts_with(b".home.orphan-")
        || name.starts_with(b"home.pre-attach-")
}

/// A redirect target is a lower-layer-relative path (never absolute, never
/// containing `.`/`..` or internal names).
fn valid_redirect_target(path: &[u8]) -> bool {
    !path.is_empty()
        && path.len() <= 4096
        && !path.starts_with(b"/")
        && path.split(|&b| b == b'/').all(|c| {
            !c.is_empty() && c != b"." && c != b".." && !is_internal_name(c)
        })
}

fn join_rel(parent: &[u8], name: &[u8]) -> Vec<u8> {
    if parent.is_empty() {
        name.to_vec()
    } else {
        let mut out = Vec::with_capacity(parent.len() + 1 + name.len());
        out.extend_from_slice(parent);
        out.push(b'/');
        out.extend_from_slice(name);
        out
    }
}

fn split_rel(rel: &[u8]) -> io::Result<(&[u8], &[u8])> {
    if rel.is_empty() {
        return Err(einval());
    }
    match rel.iter().rposition(|&b| b == b'/') {
        Some(i) => Ok((&rel[..i], &rel[i + 1..])),
        None => Ok((&[], rel)),
    }
}

fn cpath(rel: &[u8]) -> io::Result<CString> {
    if rel.is_empty() {
        return CString::new(".").map_err(|_| einval());
    }
    if rel.contains(&0) || rel.starts_with(b"/") {
        return Err(einval());
    }
    CString::new(rel.to_vec()).map_err(|_| einval())
}

/// Deterministic guest-visible st_ino for a merged path. FUSE node ids are
/// separate; this only has to be stable between readdir and lookup, and equal
/// for the same path across the lower/upper transition (copy-up).
fn ino_for_path(rel: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in rel {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    let v = h & ((1u64 << 61) - 1);
    if v < 1024 {
        v + 1024
    } else {
        v
    }
}

fn host_mode(requested: u32, is_dir: bool) -> u32 {
    // Host-side mode inside the volume tree. The storage contract (template
    // normalization, volume seeding) gives the shared service group rwx on
    // directories and rw on files, so the provision identity can traverse
    // and reclaim the tree — including the workspace-only swap's removal of
    // the old root upper, whose entries the FUSE daemon (sandlot) created.
    // Never grant SUID/SGID to a regular file; directories keep setgid so
    // children inherit the shared group. The guest still sees exactly
    // `requested` through the virtual mode override.
    let base = requested & 0o1777 & !0o002;
    if is_dir {
        base | 0o770 | 0o2000
    } else {
        base | 0o660
    }
}

/// `linux/fs.h` `FMODE_EXEC` (`1 << 5`), which the kernel carries in the
/// open request's flags for a `execve()` open (see `do_open_execat`:
/// `O_LARGEFILE | O_RDONLY | __FMODE_EXEC`). It is an internal `f_mode`
/// bit, not an open(2) flag: the legacy `openat(2)` path drops bits
/// outside `VALID_OPEN_FLAGS`, but `openat2(2)` — used below to pin
/// resolution with `RESOLVE_IN_ROOT` — rejects them with `EINVAL`.
const FMODE_EXEC_FLAG: i32 = 1 << 5;

fn open_in_root(root: &File, rel: &[u8], flags: i32, mode: Option<u32>) -> io::Result<File> {
    let c = cpath(rel)?;
    let fd = oslib::do_open_relative_to(
        root,
        &c,
        (flags & !FMODE_EXEC_FLAG) | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        mode,
    )?;
    // SAFETY: do_open_relative_to returned a fresh owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn require_regular_file(f: &File) -> io::Result<()> {
    let mut st: libc::stat64 = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstat(
            f.as_raw_fd(),
            &mut st as *mut libc::stat64 as *mut libc::stat,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    if st.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "metadata file must be a regular file",
        ));
    }
    Ok(())
}

fn open_parent(root: &File, rel: &[u8]) -> io::Result<(File, CString)> {
    let (parent, name) = split_rel(rel)?;
    let dir = open_in_root(
        root,
        parent,
        libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        None,
    )?;
    let name = CString::new(name.to_vec()).map_err(|_| einval())?;
    Ok((dir, name))
}

fn stat_at(root: &File, rel: &[u8]) -> io::Result<libc::stat64> {
    let mut st: libc::stat64 = unsafe { std::mem::zeroed() };
    if rel.is_empty() {
        let r = unsafe {
            libc::fstat(
                root.as_raw_fd(),
                &mut st as *mut libc::stat64 as *mut libc::stat,
            )
        };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        return Ok(st);
    }
    let (dir, name) = open_parent(root, rel)?;
    let r = unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            name.as_ptr(),
            &mut st as *mut libc::stat64 as *mut libc::stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(st)
}

fn mkdir_at(root: &File, rel: &[u8], mode: u32) -> io::Result<()> {
    let (dir, name) = open_parent(root, rel)?;
    let r = unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), mode) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn unlink_at(root: &File, rel: &[u8], flags: i32) -> io::Result<()> {
    let (dir, name) = open_parent(root, rel)?;
    let r = unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), flags) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn rename_at(root: &File, old_rel: &[u8], new_rel: &[u8], flags: u32) -> io::Result<()> {
    let (old_dir, old_name) = open_parent(root, old_rel)?;
    let (new_dir, new_name) = open_parent(root, new_rel)?;
    let r = unsafe {
        libc::renameat2(
            old_dir.as_raw_fd(),
            old_name.as_ptr(),
            new_dir.as_raw_fd(),
            new_name.as_ptr(),
            flags,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn symlink_at(root: &File, rel: &[u8], target: &CStr) -> io::Result<()> {
    let (dir, name) = open_parent(root, rel)?;
    let r = unsafe { libc::symlinkat(target.as_ptr(), dir.as_raw_fd(), name.as_ptr()) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn link_at(old_root: &File, old_rel: &[u8], new_root: &File, new_rel: &[u8]) -> io::Result<()> {
    let (old_dir, old_name) = open_parent(old_root, old_rel)?;
    let (new_dir, new_name) = open_parent(new_root, new_rel)?;
    let r = unsafe {
        libc::linkat(
            old_dir.as_raw_fd(),
            old_name.as_ptr(),
            new_dir.as_raw_fd(),
            new_name.as_ptr(),
            0,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn mknod_at(root: &File, rel: &[u8], mode: u32, rdev: u32) -> io::Result<()> {
    let (dir, name) = open_parent(root, rel)?;
    let r = unsafe {
        libc::mknodat(
            dir.as_raw_fd(),
            name.as_ptr(),
            mode as libc::mode_t,
            rdev as libc::dev_t,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn readlink_at(root: &File, rel: &[u8]) -> io::Result<Vec<u8>> {
    let (dir, name) = open_parent(root, rel)?;
    let mut buf = vec![0u8; libc::PATH_MAX as usize];
    let n = unsafe {
        libc::readlinkat(
            dir.as_raw_fd(),
            name.as_ptr(),
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    buf.truncate(n as usize);
    Ok(buf)
}

fn open_dir_stream(root: &File, rel: &[u8]) -> io::Result<Option<Vec<(Vec<u8>, u32)>>> {
    let dir = match open_in_root(
        root,
        rel,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        None,
    ) {
        Ok(d) => d,
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(None),
        Err(e) => return Err(e),
    };
    let raw = dir.as_raw_fd();
    // fdopendir takes ownership of the descriptor on success.
    let dp = unsafe { libc::fdopendir(raw) };
    if dp.is_null() {
        return Err(io::Error::last_os_error());
    }
    std::mem::forget(dir);
    let mut out = Vec::new();
    loop {
        // SAFETY: dp is a valid DIR* from fdopendir.
        let ent = unsafe { libc::readdir64(dp) };
        if ent.is_null() {
            break;
        }
        let name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        let bytes = name.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        let d_type = unsafe { (*ent).d_type } as u32;
        out.push((bytes.to_vec(), d_type));
    }
    unsafe {
        libc::closedir(dp);
    }
    Ok(Some(out))
}

fn d_type_from_mode(mode: u32) -> u32 {
    match mode & libc::S_IFMT {
        libc::S_IFDIR => libc::DT_DIR as u32,
        libc::S_IFREG => libc::DT_REG as u32,
        libc::S_IFLNK => libc::DT_LNK as u32,
        libc::S_IFCHR => libc::DT_CHR as u32,
        libc::S_IFBLK => libc::DT_BLK as u32,
        libc::S_IFIFO => libc::DT_FIFO as u32,
        libc::S_IFSOCK => libc::DT_SOCK as u32,
        _ => libc::DT_UNKNOWN as u32,
    }
}

fn err_is(e: &io::Error, errno: i32) -> bool {
    e.raw_os_error() == Some(errno)
}

#[derive(Clone, Debug, Default)]
struct Override {
    uid: Option<u32>,
    gid: Option<u32>,
    mode: Option<u32>,
    /// For a renamed lower-backed directory: the lower-layer path whose
    /// children this merged directory still exposes (origin redirect).
    redirect: Option<Vec<u8>>,
    /// Virtual extended attributes (never written to the host). Values are
    /// capped at MAX_XATTR_VALUE; the aggregate is capped at MAX_XATTR_BYTES.
    xattrs: HashMap<Vec<u8>, Vec<u8>>,
    /// Lower-file xattrs masked by the guest's removexattr.
    xattr_removed: HashSet<Vec<u8>>,
}

#[derive(Clone)]
struct OInode {
    rel: Vec<u8>,
    kind: u32,
    in_upper: bool,
    in_lower: bool,
    opaque: bool,
    deleted: bool,
    lookup: u64,
    /// Metadata snapshot taken when the inode is unlinked. An open fd to a
    /// deleted file must keep seeing the old owner/mode/st_ino even after a
    /// same-name file is recreated (which allocates a fresh nodeid).
    saved: Option<(Override, u64)>,
}

enum OHandle {
    File { file: File, inode: u64 },
    Dir { entries: Arc<Vec<OwnedDirEntry>>, inode: u64 },
}

struct OwnedDirEntry {
    name: CString,
    ino: u64,
    type_: u32,
}

pub struct VecDirIter {
    entries: Arc<Vec<OwnedDirEntry>>,
    idx: usize,
}

impl DirectoryIterator for VecDirIter {
    fn next(&'_ mut self) -> Option<DirEntry<'_>> {
        let e = self.entries.get(self.idx)?;
        self.idx += 1;
        Some(DirEntry {
            ino: e.ino,
            offset: self.idx as u64,
            type_: e.type_,
            name: e.name.as_c_str(),
        })
    }
}

/// The router's directory iterator: inner (passthrough) directories keep
/// their native iterator, overlay directories use the snapshot iterator.
pub enum SandswapDirIter {
    Inner(crate::read_dir::ReadDir<Vec<u8>>),
    Overlay(VecDirIter),
}

impl DirectoryIterator for SandswapDirIter {
    fn next(&'_ mut self) -> Option<DirEntry<'_>> {
        match self {
            SandswapDirIter::Inner(it) => it.next(),
            SandswapDirIter::Overlay(it) => it.next(),
        }
    }
}

struct Overlay {
    volume_dir: PathBuf,
    /// The template marker the lower/upper were validated against. Re-checked
    /// under the filter lock at activation so a volume re-stamped after
    /// preparation can never install a stale upper.
    template_ref: String,
    lower: File,
    upper: File,
    inodes: HashMap<u64, OInode>,
    by_path: HashMap<Vec<u8>, u64>,
    root_id: u64,
    handles: HashMap<u64, OHandle>,
    overrides: HashMap<Vec<u8>, Override>,
    meta: File,
    /// Valid WAL bytes following the snapshot region.
    meta_appended: u64,
    /// Offset to truncate before the next append when activation ignored a
    /// torn final WAL frame (or a torn initial header); cold activation never
    /// writes the file itself.
    meta_truncate_to: Option<u64>,
    /// Whether the file currently begins with a valid format header. An empty
    /// file gets its header lazily on the first append.
    meta_initialized: bool,
    /// Set false after a metadata persistence failure so a failed compaction or
    /// unwritable file is not retried on every subsequent mutation.
    meta_writable: bool,
    /// Aggregate virtual xattr bytes currently held in the override table.
    xattr_bytes: usize,
}

struct State {
    volume_root: Option<u64>,
    overlay: Option<Overlay>,
}

/// Backend built by `prepare_overlay` outside the root-filter lock and handed
/// to `install_overlay` under it. Holding the prepared state in this handle
/// (rather than a global slot) means a cancelled or refused switch simply
/// drops the handle and can never affect a concurrent switch.
pub struct PreparedOverlay {
    volume_dir: PathBuf,
    template_ref: String,
    overlay: Mutex<Option<Overlay>>,
}

pub struct SandswapFs {
    inner: PassthroughFs,
    state: Mutex<State>,
    /// Fast path for flat/overlay shares: when no overlay backend is active the
    /// router delegates without taking the state lock on the hot lookup path.
    overlay_active: std::sync::atomic::AtomicBool,
    /// Mirrors State::volume_root for the non-overlay OPEN/READDIR guards
    /// without taking the state lock on the workspace/home hot path.
    volume_root_ino: AtomicU64,
}

impl SandswapFs {
    pub fn new(inner: PassthroughFs) -> Self {
        SandswapFs {
            inner,
            state: Mutex::new(State {
                volume_root: None,
                overlay: None,
            }),
            overlay_active: std::sync::atomic::AtomicBool::new(false),
            volume_root_ino: AtomicU64::new(0),
        }
    }

    fn is_overlay_ino(ino: u64) -> bool {
        ino & OVL_BIT != 0
    }

    fn is_overlay_handle(h: u64) -> bool {
        h & OVL_BIT != 0
    }

    fn inner_handle(h: u64) -> u64 {
        h & !OVL_BIT
    }

    /// Control names at the volume root are the storage plane's state (the
    /// template marker, the writable upper and its stamp/meta) plus the three
    /// paths the warden mounts. With the writable upper backend active the
    /// guest view is only reachable through the chroot, but a chroot escape
    /// must still not be able to rename/delete the state the next activation
    /// parses. Non-control names keep their existing behavior.
    fn volume_control_denied(&self, parent: u64, name: &Name<'_>) -> bool {
        let st = match self.state.lock() {
            Ok(s) => s,
            Err(_) => return true,
        };
        if st.overlay.is_none() || st.volume_root != Some(parent) {
            return false;
        }
        let n = name.as_c_str().to_bytes();
        n == b"rootfs"
            || n == b"rootfs-upper"
            || n == b"workspace"
            || n == b"home"
            || is_hidden_volume_entry(n)
    }
}

/// The lower view must be a kernel read-only OverlayFS mount; refuse a
/// writable or non-overlay lower so a bad activation cannot expose the
/// shared template layers to guest writes.
fn verify_lower_ro_overlay(lower: &File) -> io::Result<()> {
    const OVERLAYFS_SUPER_MAGIC: u64 = 0x794c_7630;
    let mut sv: libc::statvfs64 = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatvfs(
            lower.as_raw_fd(),
            &mut sv as *mut libc::statvfs64 as *mut libc::statvfs,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut fs: libc::statfs64 = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatfs64(
            lower.as_raw_fd(),
            &mut fs as *mut libc::statfs64,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    if (fs.f_type as u64) != OVERLAYFS_SUPER_MAGIC
        || (sv.f_flag & libc::ST_RDONLY as libc::c_ulong) == 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a read-only OverlayFS lower mount",
        ));
    }
    Ok(())
}

impl Overlay {
    fn from_volume_dir(volume_dir: &Path) -> io::Result<Overlay> {
        // The volume directory path is bound by the filter's pinned
        // `openat(O_PATH|O_NOFOLLOW)` before this runs (a symlink final
        // component is refused there), and the lower/upper opens below are
        // `O_NOFOLLOW`. Do NOT canonicalize here: this runs on the virtio-fs
        // thread under seccomp, whose allow-list deliberately omits the
        // path-resolution syscalls canonicalize issues.
        let open_root = |p: &Path| -> io::Result<File> {
            let c = CString::new(p.as_os_str().as_bytes()).map_err(|_| einval())?;
            let fd = unsafe {
                libc::open(
                    c.as_ptr(),
                    libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(unsafe { File::from_raw_fd(fd) })
        };
        let lower = open_root(&volume_dir.join("rootfs"))?;
        let upper = open_root(&volume_dir.join("rootfs-upper"))?;

        let marker = read_small_file(&volume_dir.join(".template"))?;
        let stamp = {
            let f = open_in_root(&upper, STAMP_NAME, libc::O_RDONLY, None)?;
            read_small_file_fd(&f)?
        };
        let marker = String::from_utf8_lossy(&marker).trim().to_string();
        let stamp = String::from_utf8_lossy(&stamp).trim().to_string();
        if marker.is_empty() || stamp != marker {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "rootfs-upper template stamp {:?} does not match the volume marker {:?}",
                    stamp, marker
                ),
            ));
        }

        let meta = open_in_root(
            &upper,
            META_NAME,
            libc::O_RDWR | libc::O_CREAT | libc::O_APPEND,
            Some(0o660),
        )?;
        require_regular_file(&meta)?;
        let loaded = load_meta(&meta)?;

        let root_id = alloc_ovl_ino();
        let mut inodes = HashMap::new();
        inodes.insert(
            root_id,
            OInode {
                rel: Vec::new(),
                kind: libc::S_IFDIR,
                in_upper: true,
                in_lower: true,
                opaque: false,
                deleted: false,
                lookup: 0,
                saved: None,
            },
        );
        let mut by_path = HashMap::new();
        by_path.insert(Vec::new(), root_id);
        let ov = Overlay {
            volume_dir: volume_dir.to_path_buf(),
            template_ref: marker.clone(),
            lower,
            upper,
            inodes,
            by_path,
            root_id,
            handles: HashMap::new(),
            overrides: loaded.overrides,
            meta,
            meta_appended: loaded.appended,
            meta_truncate_to: loaded.truncate_to,
            meta_initialized: loaded.initialized,
            meta_writable: true,
            xattr_bytes: loaded.xattr_bytes,
        };
        // Activation is read-only for metadata: a valid snapshot+WAL is
        // served as-is, a torn tail is truncated lazily before the next
        // append, and an empty file gets its header on the first append.
        Ok(ov)
    }

    fn from_volume_dir_verified(volume_dir: &Path) -> io::Result<Overlay> {
        let ov = Self::from_volume_dir(volume_dir)?;
        verify_lower_ro_overlay(&ov.lower)?;
        Ok(ov)
    }

    fn root_entry(&mut self) -> io::Result<Entry> {
        let id = self.root_id;
        self.bump_lookup(id)?;
        let mut attr = stat_at(&self.lower, b"")?;
        self.present(&mut attr, b"");
        Ok(Entry {
            inode: id,
            generation: 0,
            attr,
            attr_flags: 0,
            attr_timeout: ATTR_TIMEOUT,
            entry_timeout: ATTR_TIMEOUT,
        })
    }

    fn bump_lookup(&mut self, id: u64) -> io::Result<()> {
        let ino = self.inodes.get_mut(&id).ok_or_else(|| {
            io::Error::from_raw_os_error(libc::ESTALE)
        })?;
        ino.lookup = ino.lookup.saturating_add(1);
        Ok(())
    }

    fn inode_for(
        &mut self,
        rel: &[u8],
        kind: u32,
        in_upper: bool,
        in_lower: bool,
        opaque: bool,
    ) -> io::Result<u64> {
        // Reuse a path's inode only while it is live and the object type is
        // unchanged. A path recreated after unlink (or as a different type)
        // gets a FRESH nodeid: an open fd to the deleted inode must not alias
        // the new file (the old inode stays reachable by its old nodeid until
        // the kernel forgets it, and keeps its saved owner/mode/st_ino).
        let reusable = match self.by_path.get(rel).copied() {
            Some(id) => self
                .inodes
                .get(&id)
                .map(|ino| !ino.deleted && ino.kind == kind)
                .unwrap_or(false),
            None => false,
        };
        if reusable {
            let id = self.by_path[rel];
            if let Some(ino) = self.inodes.get_mut(&id) {
                ino.in_upper = in_upper;
                ino.in_lower = in_lower;
                ino.opaque = opaque;
                ino.lookup = ino.lookup.saturating_add(1);
                return Ok(id);
            }
        }
        if self.by_path.contains_key(rel) {
            self.by_path.remove(rel);
        }
        let id = alloc_ovl_ino();
        self.inodes.insert(
            id,
            OInode {
                rel: rel.to_vec(),
                kind,
                in_upper,
                in_lower,
                opaque,
                deleted: false,
                lookup: 1,
                saved: None,
            },
        );
        self.by_path.insert(rel.to_vec(), id);
        Ok(id)
    }

    fn inode(&self, id: u64) -> io::Result<&OInode> {
        self.inodes
            .get(&id)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))
    }

    fn inode_mut(&mut self, id: u64) -> io::Result<&mut OInode> {
        self.inodes
            .get_mut(&id)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))
    }

    fn override_for(&self, rel: &[u8]) -> Option<&Override> {
        self.overrides.get(rel)
    }

    fn present(&self, st: &mut libc::stat64, rel: &[u8]) {
        st.st_uid = 0;
        st.st_gid = 0;
        st.st_dev = VIRTUAL_DEV;
        // Deterministic path-based inode: stable across copy-up and equal
        // between lookup and readdir. Hardlink identity is a documented v1
        // limitation (see the SEP).
        st.st_ino = ino_for_path(rel);
        if let Some(ov) = self.override_for(rel) {
            if let Some(uid) = ov.uid {
                st.st_uid = uid;
            }
            if let Some(gid) = ov.gid {
                st.st_gid = gid;
            }
            if let Some(mode) = ov.mode {
                st.st_mode = (st.st_mode & libc::S_IFMT) | (mode & 0o7777);
            }
        }
    }

    /// Presentation for an inode, including a deleted (open-but-unlinked)
    /// inode's frozen snapshot. The snapshot keeps the old owner/mode/st_ino
    /// visible on the surviving file descriptor after a same-name recreate.
    fn present_inode(&self, st: &mut libc::stat64, ino: &OInode) {
        st.st_uid = 0;
        st.st_gid = 0;
        st.st_dev = VIRTUAL_DEV;
        st.st_ino = match &ino.saved {
            Some((_, saved_ino)) => *saved_ino,
            None => ino_for_path(&ino.rel),
        };
        let ov = if ino.deleted {
            ino.saved.as_ref().map(|(o, _)| o)
        } else {
            self.overrides.get(&ino.rel)
        };
        if let Some(ov) = ov {
            if let Some(uid) = ov.uid {
                st.st_uid = uid;
            }
            if let Some(gid) = ov.gid {
                st.st_gid = gid;
            }
            if let Some(mode) = ov.mode {
                st.st_mode = (st.st_mode & libc::S_IFMT) | (mode & 0o7777);
            }
        }
    }

    /// Record the creating process's uid/gid as the virtual owner of a newly
    /// created inode. Presenting every new object as 0:0 makes the creating
    /// non-root process (apt's `_apt`, uid 42) a non-owner of its own file, so
    /// the kernel rejects its later fchmod/fchown with EPERM even though the
    /// overlay would happily record the metadata.
    fn record_owner(&mut self, rel: &[u8], uid: u32, gid: u32) -> io::Result<()> {
        if uid == 0 && gid == 0 {
            return Ok(());
        }
        self.record_override(rel, |o| {
            o.uid = Some(uid);
            o.gid = Some(gid);
        })
    }

    /// Resolve the lower-layer path backing a logical path, following the
    /// longest ancestor origin redirect (if any).
    fn lower_path(&self, rel: &[u8]) -> Vec<u8> {
        if rel.is_empty() {
            return Vec::new();
        }
        let mut end = rel.len();
        loop {
            if let Some(redir) = self
                .overrides
                .get(&rel[..end])
                .and_then(|o| o.redirect.as_ref())
            {
                if end == rel.len() {
                    return redir.clone();
                }
                let mut out = redir.clone();
                out.extend_from_slice(&rel[end..]);
                return out;
            }
            let Some(i) = rel[..end].iter().rposition(|&b| b == b'/') else {
                break;
            };
            if i == 0 {
                break;
            }
            end = i;
        }
        rel.to_vec()
    }

    /// Persist an origin redirect for a renamed lower-backed directory.
    fn record_redirect(&mut self, rel: &[u8], lower: &[u8]) -> io::Result<()> {
        if !valid_redirect_target(lower) {
            return Err(einval());
        }
        if !self.overrides.contains_key(rel) && self.overrides.len() >= MAX_META_ENTRIES {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        let payload = wal_redirect(rel, lower);
        let mut ov = self.overrides.get(rel).cloned().unwrap_or_default();
        ov.redirect = Some(lower.to_vec());
        self.overrides.insert(rel.to_vec(), ov);
        self.append_meta(&payload);
        Ok(())
    }

    /// Carry a path's metadata overrides (including virtual xattrs) to a new
    /// hard link name.
    fn copy_override(&mut self, src: &[u8], dst: &[u8]) -> io::Result<()> {
        if let Some(ov) = self.overrides.get(src).cloned() {
            if !self.overrides.contains_key(dst) && self.overrides.len() >= MAX_META_ENTRIES {
                return Ok(());
            }
            let old_bytes = self
                .overrides
                .get(dst)
                .map(override_xattr_bytes)
                .unwrap_or(0);
            let new_bytes = override_xattr_bytes(&ov);
            let new_total = self
                .xattr_bytes
                .saturating_sub(old_bytes)
                .saturating_add(new_bytes);
            if new_total > MAX_XATTR_BYTES {
                return Ok(());
            }
            self.xattr_bytes = new_total;
            self.overrides.insert(dst.to_vec(), ov.clone());
            self.append_meta(&wal_meta(dst, &ov));
            for (name, value) in &ov.xattrs {
                self.append_meta(&wal_xattr_set(dst, name, value));
            }
            for name in &ov.xattr_removed {
                self.append_meta(&wal_xattr_remove(dst, name));
            }
        }
        Ok(())
    }

    /// Record a mode/owner override. The operation that requested it has
    /// already succeeded; if the table is full the record is skipped and the
    /// presentation falls back to the host stat (bounded-memory policy).
    fn record_override(&mut self, rel: &[u8], f: impl FnOnce(&mut Override)) -> io::Result<()> {
        if !self.overrides.contains_key(rel) && self.overrides.len() >= MAX_META_ENTRIES {
            debug!("overlay: override table full; skipping metadata record");
            return Ok(());
        }
        let mut ov = self.overrides.get(rel).cloned().unwrap_or_default();
        f(&mut ov);
        let payload = wal_meta(rel, &ov);
        self.overrides.insert(rel.to_vec(), ov);
        self.append_meta(&payload);
        Ok(())
    }

    /// Store a virtual xattr. Values never reach the host filesystem, so the
    /// daemon needs no capability, the host volume never carries guest
    /// capabilities, and a shared backend without xattr support still works.
    fn record_xattr_set(&mut self, rel: &[u8], name: &[u8], value: &[u8]) -> io::Result<()> {
        if !valid_meta_xattr_name(name) || value.len() > MAX_XATTR_VALUE {
            return Err(io::Error::from_raw_os_error(libc::E2BIG));
        }
        if !self.overrides.contains_key(rel) && self.overrides.len() >= MAX_META_ENTRIES {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        let mut ov = self.overrides.get(rel).cloned().unwrap_or_default();
        let old_bytes = override_xattr_bytes(&ov);
        ov.xattrs.insert(name.to_vec(), value.to_vec());
        ov.xattr_removed.remove(name);
        let new_total = self
            .xattr_bytes
            .saturating_sub(old_bytes)
            .saturating_add(override_xattr_bytes(&ov));
        if new_total > MAX_XATTR_BYTES {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        self.xattr_bytes = new_total;
        let payload = wal_xattr_set(rel, name, value);
        self.overrides.insert(rel.to_vec(), ov);
        self.append_meta(&payload);
        Ok(())
    }

    /// Mask a lower xattr (the guest's removexattr), or drop a virtual one.
    fn record_xattr_removed(&mut self, rel: &[u8], name: &[u8]) -> io::Result<()> {
        if !valid_meta_xattr_name(name) {
            return Err(io::Error::from_raw_os_error(libc::E2BIG));
        }
        if !self.overrides.contains_key(rel) && self.overrides.len() >= MAX_META_ENTRIES {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        let mut ov = self.overrides.get(rel).cloned().unwrap_or_default();
        let old_bytes = override_xattr_bytes(&ov);
        ov.xattrs.remove(name);
        ov.xattr_removed.insert(name.to_vec());
        let new_total = self
            .xattr_bytes
            .saturating_sub(old_bytes)
            .saturating_add(override_xattr_bytes(&ov));
        if new_total > MAX_XATTR_BYTES {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        self.xattr_bytes = new_total;
        let payload = wal_xattr_remove(rel, name);
        self.overrides.insert(rel.to_vec(), ov);
        self.append_meta(&payload);
        Ok(())
    }

    /// Drop every override for a path and its descendants (unlink/rmdir and
    /// rename-over-a-target). A tombstone record makes the deletion survive a
    /// reload; recreating the path then starts from clean metadata.
    fn remove_overrides(&mut self, rel: &[u8]) {
        let mut prefix = rel.to_vec();
        prefix.push(b'/');
        let keys: Vec<Vec<u8>> = self
            .overrides
            .keys()
            .filter(|k| k.as_slice() == rel || k.starts_with(&prefix))
            .cloned()
            .collect();
        let mut removed = false;
        for k in keys {
            if let Some(ov) = self.overrides.remove(&k) {
                removed = true;
                self.xattr_bytes = self
                    .xattr_bytes
                    .saturating_sub(override_xattr_bytes(&ov));
            }
        }
        if removed {
            self.append_meta(&wal_delete(rel));
        }
    }

    fn append_meta(&mut self, payload: &[u8]) {
        if !self.meta_writable {
            return;
        }
        if payload.len() > MAX_META_RECORD_BYTES {
            debug!("overlay: metadata record exceeds the record cap; disabling appends");
            self.meta_writable = false;
            return;
        }
        if self.meta_appended >= MAX_WAL_BYTES {
            if let Err(e) = self.compact_meta() {
                debug!("overlay: meta compaction failed: {e}");
                self.meta_writable = false;
                return;
            }
        }
        let frame = encode_meta_frame(payload);
        if let Err(e) = self.prepare_meta_append() {
            debug!("overlay: meta append preparation failed: {e}");
            self.meta_writable = false;
            return;
        }
        self.meta_appended = self.meta_appended.saturating_add(frame.len() as u64);
        if let Err(e) = self.meta.write_all(&frame) {
            // Persistence is best-effort: the in-memory view stays
            // authoritative for this generation.
            debug!("overlay: meta append failed: {e}");
            self.meta_writable = false;
            return;
        }
        if self.meta_appended >= MAX_WAL_BYTES {
            if let Err(e) = self.compact_meta() {
                debug!("overlay: meta compaction failed: {e}");
                self.meta_writable = false;
            }
        }
    }

    /// Repairs ignored by activation are deferred to the first append: cold
    /// activation never truncates, writes a header, or compacts metadata.
    fn prepare_meta_append(&mut self) -> io::Result<()> {
        if let Some(end) = self.meta_truncate_to.take() {
            let rc = unsafe { libc::ftruncate(self.meta.as_raw_fd(), end as libc::off_t) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                self.meta_truncate_to = Some(end);
                return Err(err);
            }
            self.meta_truncate_to = None;
        }
        if !self.meta_initialized {
            let header = encode_meta_header(0, 0, &[]);
            self.meta.write_all(&header)?;
            self.meta_initialized = true;
            self.meta_appended = 0;
        }
        Ok(())
    }

    /// Rewrite the snapshot as a compact binary image (tmp file + rename),
    /// fsync it, and reopen the append handle.
    fn compact_meta(&mut self) -> io::Result<()> {
        if self.overrides.len() > MAX_META_ENTRIES {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        let mut body = Vec::with_capacity(4096);
        let mut entries: Vec<(&Vec<u8>, &Override)> = self.overrides.iter().collect();
        entries.sort_by(|a, b| a.0.cmp(b.0));
        for (rel, ov) in entries {
            encode_snapshot_entry(&mut body, rel, ov);
            if body.len() as u64 > MAX_SNAPSHOT_BYTES {
                return Err(io::Error::from_raw_os_error(libc::ENOSPC));
            }
        }
        let header = encode_meta_header(
            body.len() as u64,
            self.overrides.len() as u32,
            &body,
        );
        {
            let tmp = open_in_root(
                &self.upper,
                META_TMP_NAME,
                libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_NOFOLLOW,
                Some(0o660),
            )?;
            let mut tmp = tmp;
            tmp.write_all(&header)?;
            tmp.write_all(&body)?;
            tmp.flush()?;
            if unsafe { libc::fdatasync(tmp.as_raw_fd()) } < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        rename_at(&self.upper, META_TMP_NAME, META_NAME, 0)?;
        // fsync the directory so the rename survives a crash.
        if let Ok(dir) = open_in_root(
            &self.upper,
            b"",
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            None,
        ) {
            let _ = unsafe { libc::fsync(dir.as_raw_fd()) };
        }
        let c = cpath(META_NAME)?;
        let fd = unsafe {
            libc::openat(
                self.upper.as_raw_fd(),
                c.as_ptr(),
                libc::O_RDWR | libc::O_APPEND | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        self.meta = unsafe { File::from_raw_fd(fd) };
        self.meta_appended = 0;
        self.meta_truncate_to = None;
        self.meta_initialized = true;
        self.meta_writable = true;
        Ok(())
    }

    fn sync_meta(&mut self) {
        let _ = unsafe { libc::fdatasync(self.meta.as_raw_fd()) };
    }

    /// Directory fsync: persist the upper directory's entries (creates,
    /// renames) and the virtual metadata store, matching the passthrough's
    /// fsyncdir semantics that the overlay previously no-oped. A lower-only
    /// directory has no host-side changes; the meta sync still covers the
    /// overrides recorded under it.
    fn fsyncdir(&mut self, inode: u64, datasync: bool) -> io::Result<()> {
        let ino = self.inode(inode)?.clone();
        if ino.kind != libc::S_IFDIR {
            return Err(enotdir());
        }
        if let Ok(dir) = open_in_root(
            &self.upper,
            &ino.rel,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            None,
        ) {
            let r = unsafe {
                if datasync {
                    libc::fdatasync(dir.as_raw_fd())
                } else {
                    libc::fsync(dir.as_raw_fd())
                }
            };
            if r < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        self.sync_meta();
        Ok(())
    }

    fn lower_xattr_exists(&self, rel: &[u8], name: &[u8]) -> bool {
        let lower_rel = self.lower_path(rel);
        match open_in_root(&self.lower, &lower_rel, libc::O_RDONLY | libc::O_NONBLOCK, None) {
            Ok(f) => xattr_len(f.as_raw_fd(), name).is_some(),
            Err(_) => false,
        }
    }

    fn xattr_get(&mut self, inode: u64, name: &[u8], size: u32) -> io::Result<GetxattrReply> {
        let ino = self.inode(inode)?.clone();
        if ino.deleted {
            return Err(enodata());
        }
        if ino.kind == libc::S_IFLNK {
            return Err(eopnotsupp());
        }
        if let Some(ov) = self.overrides.get(&ino.rel) {
            if let Some(v) = ov.xattrs.get(name) {
                return reply_xattr(v, size);
            }
            if ov.xattr_removed.contains(name) {
                return Err(enodata());
            }
        }
        if ino.in_lower {
            let lower_rel = self.lower_path(&ino.rel);
            if let Ok(f) =
                open_in_root(&self.lower, &lower_rel, libc::O_RDONLY | libc::O_NONBLOCK, None)
            {
                match fd_get_xattr(f.as_raw_fd(), name, size) {
                    Ok(r) => return Ok(r),
                    Err(e) if err_is(&e, libc::ENODATA) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        Err(enodata())
    }

    fn xattr_list(&mut self, inode: u64, size: u32) -> io::Result<ListxattrReply> {
        let ino = self.inode(inode)?.clone();
        if ino.deleted {
            return if size == 0 {
                Ok(ListxattrReply::Count(0))
            } else {
                Ok(ListxattrReply::Names(Vec::new()))
            };
        }
        if ino.kind == libc::S_IFLNK {
            return Err(eopnotsupp());
        }
        let mut names: HashSet<Vec<u8>> = HashSet::new();
        if ino.in_lower {
            let lower_rel = self.lower_path(&ino.rel);
            if let Ok(f) =
                open_in_root(&self.lower, &lower_rel, libc::O_RDONLY | libc::O_NONBLOCK, None)
            {
                if let Ok(list) = fd_list_xattrs(f.as_raw_fd()) {
                    names.extend(list);
                }
            }
        }
        if let Some(ov) = self.overrides.get(&ino.rel) {
            names.extend(ov.xattrs.keys().cloned());
            for n in &ov.xattr_removed {
                names.remove(n);
            }
        }
        let mut buf = Vec::new();
        for n in names {
            buf.extend_from_slice(&n);
            buf.push(0);
        }
        if size == 0 {
            return Ok(ListxattrReply::Count(buf.len() as u32));
        }
        if (size as usize) < buf.len() {
            return Err(io::Error::from_raw_os_error(libc::ERANGE));
        }
        Ok(ListxattrReply::Names(buf))
    }

    fn xattr_set(
        &mut self,
        inode: u64,
        name: &[u8],
        value: &[u8],
        flags: u32,
    ) -> io::Result<()> {
        const XATTR_CREATE: u32 = 1;
        const XATTR_REPLACE: u32 = 2;
        if flags & !(XATTR_CREATE | XATTR_REPLACE) != 0 {
            return Err(einval());
        }
        let ino = self.inode(inode)?.clone();
        if ino.deleted {
            return Err(enoent());
        }
        if ino.kind == libc::S_IFLNK {
            return Err(eopnotsupp());
        }
        let masked = self
            .overrides
            .get(&ino.rel)
            .map(|o| o.xattr_removed.contains(name))
            .unwrap_or(false);
        let virt = self
            .overrides
            .get(&ino.rel)
            .map(|o| o.xattrs.contains_key(name))
            .unwrap_or(false);
        let exists = virt || (!masked && ino.in_lower && self.lower_xattr_exists(&ino.rel, name));
        if flags & XATTR_CREATE != 0 && exists {
            return Err(io::Error::from_raw_os_error(libc::EEXIST));
        }
        if flags & XATTR_REPLACE != 0 && !exists {
            return Err(enodata());
        }
        self.record_xattr_set(&ino.rel, name, value)
    }

    fn xattr_remove(&mut self, inode: u64, name: &[u8]) -> io::Result<()> {
        let ino = self.inode(inode)?.clone();
        if ino.deleted {
            return Err(enoent());
        }
        if ino.kind == libc::S_IFLNK {
            return Err(eopnotsupp());
        }
        let masked = self
            .overrides
            .get(&ino.rel)
            .map(|o| o.xattr_removed.contains(name))
            .unwrap_or(false);
        let virt = self
            .overrides
            .get(&ino.rel)
            .map(|o| o.xattrs.contains_key(name))
            .unwrap_or(false);
        let lower = !masked && ino.in_lower && self.lower_xattr_exists(&ino.rel, name);
        if !virt && !lower {
            return Err(enodata());
        }
        self.record_xattr_removed(&ino.rel, name)
    }

    fn has_whiteout(&self, parent_rel: &[u8], name: &[u8]) -> bool {
        let mut wh = Vec::with_capacity(WH_PREFIX.len() + name.len());
        wh.extend_from_slice(WH_PREFIX);
        wh.extend_from_slice(name);
        let rel = join_rel(parent_rel, &wh);
        stat_at(&self.upper, &rel).is_ok()
    }

    /// Merged-view existence check that does NOT allocate/increment an
    /// inode: used by the create/mkdir/symlink/mknod/link/rename refusals.
    fn exists_merged(&self, parent_rel: &[u8], name: &[u8]) -> bool {
        let rel = join_rel(parent_rel, name);
        if stat_at(&self.upper, &rel).is_ok() {
            return true;
        }
        if self.is_opaque(parent_rel) || self.has_whiteout(parent_rel, name) {
            return false;
        }
        let lower_rel = self.lower_path(&rel);
        stat_at(&self.lower, &lower_rel).is_ok()
    }

    fn remove_whiteout(&self, parent_rel: &[u8], name: &[u8]) -> io::Result<()> {
        let mut wh = Vec::with_capacity(WH_PREFIX.len() + name.len());
        wh.extend_from_slice(WH_PREFIX);
        wh.extend_from_slice(name);
        let rel = join_rel(parent_rel, &wh);
        match unlink_at(&self.upper, &rel, 0) {
            Ok(()) => Ok(()),
            Err(e) if err_is(&e, libc::ENOENT) => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn create_whiteout(&mut self, parent_rel: &[u8], name: &[u8]) -> io::Result<()> {
        ensure_upper_dir(self, parent_rel)?;
        let mut wh = Vec::with_capacity(WH_PREFIX.len() + name.len());
        wh.extend_from_slice(WH_PREFIX);
        wh.extend_from_slice(name);
        let rel = join_rel(parent_rel, &wh);
        match open_in_root(
            &self.upper,
            &rel,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            Some(0o660),
        ) {
            Ok(_) => Ok(()),
            Err(e) if err_is(&e, libc::EEXIST) => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn is_opaque(&self, rel: &[u8]) -> bool {
        let p = join_rel(rel, OPAQUE_NAME);
        stat_at(&self.upper, &p).is_ok()
    }

    fn mark_opaque(&mut self, rel: &[u8]) -> io::Result<()> {
        let p = join_rel(rel, OPAQUE_NAME);
        match open_in_root(
            &self.upper,
            &p,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            Some(0o660),
        ) {
            Ok(_) => Ok(()),
            Err(e) if err_is(&e, libc::EEXIST) => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn lookup(&mut self, parent: u64, name: &[u8]) -> io::Result<Entry> {
        if is_internal_name(name) {
            return Err(enoent());
        }
        let parent_rel = self.inode(parent)?.rel.clone();
        let parent_opaque = self.is_opaque(&parent_rel);
        let rel = join_rel(&parent_rel, name);
        let up = stat_at(&self.upper, &rel).ok();
        let up_ok = up.is_some();
        if !up_ok && (parent_opaque || self.has_whiteout(&parent_rel, name)) {
            return Err(enoent());
        }
        let lower_rel = self.lower_path(&rel);
        let low = stat_at(&self.lower, &lower_rel).ok();
        let st = match up {
            Some(st) => st,
            None => match low {
                Some(st) => st,
                None => return Err(enoent()),
            },
        };
        let kind = st.st_mode & libc::S_IFMT;
        let opaque = kind == libc::S_IFDIR && up_ok && self.is_opaque(&rel);
        let id = self.inode_for(&rel, kind, up_ok, low.is_some(), opaque)?;
        let mut attr = st;
        self.present(&mut attr, &rel);
        Ok(Entry {
            inode: id,
            generation: 0,
            attr,
            attr_flags: 0,
            attr_timeout: ATTR_TIMEOUT,
            entry_timeout: ATTR_TIMEOUT,
        })
    }

    fn current_stat(&self, ino: &OInode) -> io::Result<libc::stat64> {
        if ino.rel.is_empty() {
            return stat_at(&self.lower, b"");
        }
        if ino.in_upper {
            if let Ok(st) = stat_at(&self.upper, &ino.rel) {
                return Ok(st);
            }
        }
        if ino.in_lower {
            let lower_rel = self.lower_path(&ino.rel);
            if let Ok(st) = stat_at(&self.lower, &lower_rel) {
                return Ok(st);
            }
        }
        // A merged directory lives in the upper even when its lower half
        // vanished; fall through to an explicit ENOENT.
        Err(enoent())
    }

    fn getattr(
        &mut self,
        inode: u64,
        handle: Option<u64>,
    ) -> io::Result<(libc::stat64, Duration)> {
        let ino = self.inode(inode)?.clone();
        if ino.deleted {
            if let Some(h) = handle {
                if let Some(OHandle::File { file, .. }) = self.handles.get(&h) {
                    let mut st: libc::stat64 = unsafe { std::mem::zeroed() };
                    let r = unsafe {
                        libc::fstat(
                            file.as_raw_fd(),
                            &mut st as *mut libc::stat64 as *mut libc::stat,
                        )
                    };
                    if r < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    self.present_inode(&mut st, &ino);
                    return Ok((st, ATTR_TIMEOUT));
                }
            }
            return Err(enoent());
        }
        let mut st = self.current_stat(&ino)?;
        self.present_inode(&mut st, &ino);
        Ok((st, ATTR_TIMEOUT))
    }

    fn ensure_upper(&mut self, inode: u64, truncate: bool) -> io::Result<()> {
        let ino = self.inode(inode)?.clone();
        if ino.in_upper {
            return Ok(());
        }
        if ino.kind == libc::S_IFDIR {
            return Err(eisdir());
        }
        let (parent_rel, name) = split_rel(&ino.rel)?;
        ensure_upper_dir(self, parent_rel)?;
        self.remove_whiteout(parent_rel, name)?;
        let lower_rel = self.lower_path(&ino.rel);
        let st = stat_at(&self.lower, &lower_rel)?;
        match st.st_mode & libc::S_IFMT {
            libc::S_IFLNK => {
                let target = readlink_at(&self.lower, &lower_rel)?;
                let target = CString::new(target).map_err(|_| einval())?;
                symlink_at(&self.upper, &ino.rel, &target)?;
            }
            libc::S_IFREG => {
                let src = open_in_root(&self.lower, &lower_rel, libc::O_RDONLY, None)?;
                let tmp_rel = tmp_name(&ino.rel);
                let dst = open_in_root(
                    &self.upper,
                    &tmp_rel,
                    libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
                    Some(0o660),
                )?;
                if !truncate {
                    copy_fd(&src, &dst)?;
                }
                let shown = st.st_mode as u32 & 0o7777;
                let want = host_mode(shown, false);
                let _ = unsafe { libc::fchmod(dst.as_raw_fd(), want) };
                // Publish atomically and drop the whiteout.
                rename_at(&self.upper, &tmp_rel, &ino.rel, 0)?;
                let has_mode_override = self
                    .overrides
                    .get(&ino.rel)
                    .map_or(false, |o| o.mode.is_some());
                if !has_mode_override && want & 0o7777 != shown {
                    self.record_override(&ino.rel, |o| o.mode = Some(shown))?;
                }
            }
            other => {
                let _ = other;
                return Err(eopnotsupp());
            }
        }
        let ino = self.inode_mut(inode)?;
        ino.in_upper = true;
        ino.deleted = false;
        Ok(())
    }

    fn copy_up_dir(&mut self, rel: &[u8]) -> io::Result<()> {
        let lower_rel = self.lower_path(rel);
        self.copy_up_dir_from(rel, &lower_rel)
    }

    fn copy_up_dir_from(&mut self, rel: &[u8], lower_rel: &[u8]) -> io::Result<()> {
        if stat_at(&self.upper, rel).is_ok() {
            return Ok(());
        }
        let (parent_rel, name) = split_rel(rel)?;
        ensure_upper_dir(self, parent_rel)?;
        self.remove_whiteout(parent_rel, name)?;
        let st = stat_at(&self.lower, lower_rel)?;
        let shown = st.st_mode as u32 & 0o7777;
        let dir_host = host_mode(shown, true);
        mkdir_at(&self.upper, rel, 0o770)?;
        chmod_at(&self.upper, rel, dir_host)?;
        let has_mode_override = self
            .overrides
            .get(rel)
            .map_or(false, |o| o.mode.is_some());
        if !has_mode_override && dir_host & 0o7777 != shown {
            self.record_override(rel, |o| o.mode = Some(shown))?;
        }
        let entries = open_dir_stream(&self.lower, lower_rel)?.unwrap_or_default();
        for (child, _) in entries {
            if is_internal_name(&child) {
                continue;
            }
            let child_rel = join_rel(rel, &child);
            let child_lower = join_rel(lower_rel, &child);
            let cst = stat_at(&self.lower, &child_lower)?;
            match cst.st_mode & libc::S_IFMT {
                libc::S_IFDIR => self.copy_up_dir_from(&child_rel, &child_lower)?,
                libc::S_IFLNK => {
                    let target = readlink_at(&self.lower, &child_lower)?;
                    let target = CString::new(target).map_err(|_| einval())?;
                    symlink_at(&self.upper, &child_rel, &target)?;
                }
                libc::S_IFREG => {
                    self.ensure_upper_for_rel_at(&child_rel, &child_lower)?;
                }
                _ => {}
            }
        }
        self.mark_opaque(rel)?;
        Ok(())
    }

    fn ensure_upper_for_rel(&mut self, rel: &[u8]) -> io::Result<()> {
        let lower_rel = self.lower_path(rel);
        self.ensure_upper_for_rel_at(rel, &lower_rel)
    }

    fn ensure_upper_for_rel_at(&mut self, rel: &[u8], lower_rel: &[u8]) -> io::Result<()> {
        if stat_at(&self.upper, rel).is_ok() {
            return Ok(());
        }
        let st = stat_at(&self.lower, lower_rel)?;
        let (parent_rel, name) = split_rel(rel)?;
        ensure_upper_dir(self, parent_rel)?;
        self.remove_whiteout(parent_rel, name)?;
        match st.st_mode & libc::S_IFMT {
            libc::S_IFLNK => {
                let target = readlink_at(&self.lower, lower_rel)?;
                let target = CString::new(target).map_err(|_| einval())?;
                symlink_at(&self.upper, rel, &target)?;
            }
            libc::S_IFDIR => {
                self.copy_up_dir_from(rel, lower_rel)?;
            }
            libc::S_IFREG => {
                let src = open_in_root(&self.lower, lower_rel, libc::O_RDONLY, None)?;
                let tmp_rel = tmp_name(rel);
                let dst = open_in_root(
                    &self.upper,
                    &tmp_rel,
                    libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
                    Some(0o660),
                )?;
                copy_fd(&src, &dst)?;
                let shown = st.st_mode as u32 & 0o7777;
                let want = host_mode(shown, false);
                let _ = unsafe { libc::fchmod(dst.as_raw_fd(), want) };
                rename_at(&self.upper, &tmp_rel, rel, 0)?;
                let has_mode_override = self
                    .overrides
                    .get(rel)
                    .map_or(false, |o| o.mode.is_some());
                if !has_mode_override && want & 0o7777 != shown {
                    self.record_override(rel, |o| o.mode = Some(shown))?;
                }
            }
            _ => return Err(eopnotsupp()),
        }
        Ok(())
    }

    fn setattr(
        &mut self,
        inode: u64,
        attr: libc::stat64,
        handle: Option<u64>,
        valid: SetattrValid,
    ) -> io::Result<(libc::stat64, Duration)> {
        let ino = self.inode(inode)?.clone();
        if ino.kind == libc::S_IFLNK
            && valid.intersects(
                SetattrValid::MODE | SetattrValid::SIZE | SetattrValid::CTIME,
            )
        {
            return Err(eopnotsupp());
        }
        if valid.contains(SetattrValid::SIZE) {
            // Data copy-up (O_TRUNC fast path when the target is truncated).
            // Truncate by path: an open handle references the same inode, so
            // this also covers the handle case without borrowing the handle
            // table across the metadata updates below.
            self.ensure_upper(inode, attr.st_size == 0)?;
            let rel = ino.rel.clone();
            let f = open_in_root(
                &self.upper,
                &rel,
                libc::O_WRONLY | libc::O_NOFOLLOW,
                None,
            )?;
            if unsafe { libc::ftruncate(f.as_raw_fd(), attr.st_size) } < 0 {
                return Err(io::Error::last_os_error());
            }
            let _ = handle;
        }
        if valid.contains(SetattrValid::MODE) {
            let requested = (attr.st_mode as u32) & 0o7777;
            let rel = ino.rel.clone();
            self.record_override(&rel, |ov| ov.mode = Some(requested))?;
        }
        if valid.intersects(SetattrValid::UID | SetattrValid::GID) {
            let rel = ino.rel.clone();
            let uid = valid
                .contains(SetattrValid::UID)
                .then_some(attr.st_uid)
                .filter(|u| *u != u32::MAX);
            let gid = valid
                .contains(SetattrValid::GID)
                .then_some(attr.st_gid)
                .filter(|g| *g != u32::MAX);
            self.record_override(&rel, |ov| {
                if let Some(u) = uid {
                    ov.uid = Some(u);
                }
                if let Some(g) = gid {
                    ov.gid = Some(g);
                }
            })?;
        }
        if valid.contains(SetattrValid::KILL_SUIDGID) {
            let rel = ino.rel.clone();
            let cur = self.overrides.get(&rel).cloned().unwrap_or_default();
            let mode = cur.mode.unwrap_or_else(|| {
                self.current_stat(&ino)
                    .map(|st| (st.st_mode as u32) & 0o7777)
                    .unwrap_or(0)
            }) & !0o6000;
            self.record_override(&rel, |ov| ov.mode = Some(mode))?;
        }
        if valid.intersects(
            SetattrValid::ATIME | SetattrValid::MTIME
                | SetattrValid::ATIME_NOW | SetattrValid::MTIME_NOW,
        ) {
            if ino.in_upper {
                let rel = ino.rel.clone();
                let mut tv = [
                    libc::timespec {
                        tv_sec: 0,
                        tv_nsec: libc::UTIME_OMIT,
                    },
                    libc::timespec {
                        tv_sec: 0,
                        tv_nsec: libc::UTIME_OMIT,
                    },
                ];
                if valid.contains(SetattrValid::ATIME_NOW) {
                    tv[0].tv_nsec = libc::UTIME_NOW;
                } else if valid.contains(SetattrValid::ATIME) {
                    tv[0].tv_sec = attr.st_atime;
                    tv[0].tv_nsec = attr.st_atime_nsec as i64;
                }
                if valid.contains(SetattrValid::MTIME_NOW) {
                    tv[1].tv_nsec = libc::UTIME_NOW;
                } else if valid.contains(SetattrValid::MTIME) {
                    tv[1].tv_sec = attr.st_mtime;
                    tv[1].tv_nsec = attr.st_mtime_nsec as i64;
                }
                let (dir, name) = open_parent(&self.upper, &rel)?;
                if unsafe {
                    libc::utimensat(
                        dir.as_raw_fd(),
                        name.as_ptr(),
                        tv.as_ptr(),
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                } < 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
        }
        self.post_metadata(inode)?;
        self.getattr(inode, handle)
    }

    fn post_metadata(&mut self, inode: u64) -> io::Result<()> {
        let _ = inode;
        Ok(())
    }

    fn open_file(&mut self, inode: u64, flags: u32) -> io::Result<(Option<u64>, OpenOptions)> {
        let ino = self.inode(inode)?.clone();
        if ino.deleted {
            return Err(enoent());
        }
        let write = flags & (libc::O_WRONLY | libc::O_RDWR | libc::O_TRUNC | libc::O_APPEND) as u32
            != 0;
        if write {
            if ino.kind == libc::S_IFDIR {
                return Err(eisdir());
            }
            let trunc = flags & libc::O_TRUNC as u32 != 0;
            self.ensure_upper(inode, trunc)?;
        }
        let ino = self.inode(inode)?.clone();
        let (root, path) = if ino.in_upper {
            (&self.upper, ino.rel.clone())
        } else {
            (&self.lower, self.lower_path(&ino.rel))
        };
        let file = open_in_root(root, &path, flags as i32, None)?;
        let local = alloc_ovl_handle_local();
        self.handles.insert(local, OHandle::File { file, inode });
        Ok((Some(local), OpenOptions::empty()))
    }

    fn create(
        &mut self,
        parent: u64,
        name: &[u8],
        mode: u32,
        flags: u32,
        umask: u32,
        uid: u32,
        gid: u32,
    ) -> io::Result<(Entry, Option<u64>, OpenOptions)> {
        if is_internal_name(name) {
            return Err(enoent());
        }
        let parent_rel = self.inode(parent)?.rel.clone();
        let rel = join_rel(&parent_rel, name);
        let up = stat_at(&self.upper, &rel).ok();
        let lower_rel = self.lower_path(&rel);
        let low_raw = stat_at(&self.lower, &lower_rel).ok();
        let hidden = self.is_opaque(&parent_rel) || self.has_whiteout(&parent_rel, name);
        let low = if hidden { None } else { low_raw };
        let exists = up.is_some() || low.is_some();
        if exists && flags & libc::O_EXCL as u32 != 0 {
            return Err(io::Error::from_raw_os_error(libc::EEXIST));
        }
        if up.is_none() {
            if low.is_some() && flags & libc::O_TRUNC as u32 == 0 {
                // Preserve the base file's contents on a non-truncating create.
                self.ensure_upper_for_rel(&rel)?;
            } else {
                // A genuinely new inode records its creator as the virtual
                // owner. A truncating open of an existing lower file keeps
                // the base file's owner (POSIX: truncation does not chown).
                let new_inode = low.is_none();
                ensure_upper_dir(self, &parent_rel)?;
                self.remove_whiteout(&parent_rel, name)?;
                let requested = (mode & !umask) & 0o7777;
                let host = host_mode(requested, false);
                let f = open_in_root(
                    &self.upper,
                    &rel,
                    (flags as i32) | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW,
                    Some(host),
                )?;
                // The process umask must not change the host mode the guest
                // was promised; chmod the created fd explicitly.
                let _ = unsafe { libc::fchmod(f.as_raw_fd(), host) };
                drop(f);
                if requested != host & 0o7777 {
                    self.record_override(&rel, |ov| ov.mode = Some(requested))?;
                }
                if new_inode {
                    self.record_owner(&rel, uid, gid)?;
                }
            }
        }
        let entry = self.lookup(parent, name)?;
        let open_flags = flags & !((libc::O_CREAT | libc::O_EXCL) as u32);
        let (handle, opts) = self.open_file(entry.inode, open_flags)?;
        Ok((entry, handle, opts))
    }

    fn mkdir(
        &mut self,
        parent: u64,
        name: &[u8],
        mode: u32,
        umask: u32,
        uid: u32,
        gid: u32,
    ) -> io::Result<Entry> {
        if is_internal_name(name) {
            return Err(enoent());
        }
        let parent_rel = self.inode(parent)?.rel.clone();
        let rel = join_rel(&parent_rel, name);
        if self.exists_merged(&parent_rel, name) {
            return Err(io::Error::from_raw_os_error(libc::EEXIST));
        }
        ensure_upper_dir(self, &parent_rel)?;
        self.remove_whiteout(&parent_rel, name)?;
        let requested = (mode & !umask) & 0o7777;
        let host = host_mode(requested, true);
        mkdir_at(&self.upper, &rel, 0o770)?;
        chmod_at(&self.upper, &rel, host)?;
        if requested != host & 0o7777 {
            self.record_override(&rel, |ov| ov.mode = Some(requested))?;
        }
        self.record_owner(&rel, uid, gid)?;
        self.mark_opaque(&rel)?;
        self.lookup(parent, name)
    }

    fn symlink(
        &mut self,
        parent: u64,
        name: &[u8],
        target: &CStr,
        uid: u32,
        gid: u32,
    ) -> io::Result<Entry> {
        if is_internal_name(name) {
            return Err(enoent());
        }
        let parent_rel = self.inode(parent)?.rel.clone();
        if self.exists_merged(&parent_rel, name) {
            return Err(io::Error::from_raw_os_error(libc::EEXIST));
        }
        ensure_upper_dir(self, &parent_rel)?;
        self.remove_whiteout(&parent_rel, name)?;
        let rel = join_rel(&parent_rel, name);
        symlink_at(&self.upper, &rel, target)?;
        self.record_owner(&rel, uid, gid)?;
        self.lookup(parent, name)
    }

    fn mknod(
        &mut self,
        parent: u64,
        name: &[u8],
        mode: u32,
        rdev: u32,
        umask: u32,
        uid: u32,
        gid: u32,
    ) -> io::Result<Entry> {
        if is_internal_name(name) {
            return Err(enoent());
        }
        let fmt = mode & libc::S_IFMT;
        if fmt == libc::S_IFCHR || fmt == libc::S_IFBLK {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
        if fmt != libc::S_IFREG && fmt != libc::S_IFIFO && fmt != libc::S_IFSOCK {
            return Err(einval());
        }
        let parent_rel = self.inode(parent)?.rel.clone();
        if self.exists_merged(&parent_rel, name) {
            return Err(io::Error::from_raw_os_error(libc::EEXIST));
        }
        ensure_upper_dir(self, &parent_rel)?;
        self.remove_whiteout(&parent_rel, name)?;
        let rel = join_rel(&parent_rel, name);
        let requested = (mode & !umask) & 0o7777;
        let host = (fmt & libc::S_IFMT) | host_mode(requested, false);
        mknod_at(&self.upper, &rel, host, rdev)?;
        chmod_at(&self.upper, &rel, host)?;
        if requested != host & 0o7777 {
            self.record_override(&rel, |ov| ov.mode = Some(requested))?;
        }
        self.record_owner(&rel, uid, gid)?;
        self.lookup(parent, name)
    }

    fn unlink(&mut self, parent: u64, name: &[u8]) -> io::Result<()> {
        if is_internal_name(name) {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
        let parent_rel = self.inode(parent)?.rel.clone();
        let rel = join_rel(&parent_rel, name);
        let up = stat_at(&self.upper, &rel).ok();
        let lower_rel = self.lower_path(&rel);
        let low = stat_at(&self.lower, &lower_rel).ok();
        if let Some(st) = up.as_ref().or(low.as_ref()) {
            if st.st_mode & libc::S_IFMT == libc::S_IFDIR {
                return Err(eisdir());
            }
        }
        if up.is_some() {
            unlink_at(&self.upper, &rel, 0)?;
        }
        if low.is_some() {
            self.create_whiteout(&parent_rel, name)?;
        }
        if up.is_none() && low.is_none() {
            return Err(enoent());
        }
        let saved = self.overrides.get(&rel).cloned();
        if let Some(id) = self.by_path.get(&rel).copied() {
            if let Some(ino) = self.inodes.get_mut(&id) {
                ino.deleted = true;
                ino.in_upper = false;
                ino.in_lower = false;
                ino.saved = saved.map(|o| (o, ino_for_path(&rel) ^ 0x9e37_79b9_7f4a_7c15 ^ id));
            }
        }
        self.remove_overrides(&rel);
        Ok(())
    }

    fn merged_dir_has_visible_entries(&self, rel: &[u8]) -> io::Result<bool> {
        if let Some(entries) = open_dir_stream(&self.upper, rel)? {
            if entries.iter().any(|(name, _)| !is_internal_name(name)) {
                return Ok(true);
            }
        }
        if !self.is_opaque(rel) {
            let lower_rel = self.lower_path(rel);
            if let Some(entries) = open_dir_stream(&self.lower, &lower_rel)? {
                for (name, _) in entries {
                    if is_internal_name(&name) || self.has_whiteout(rel, &name) {
                        continue;
                    }
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn rmdir(&mut self, parent: u64, name: &[u8]) -> io::Result<()> {
        if is_internal_name(name) {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
        let parent_rel = self.inode(parent)?.rel.clone();
        let rel = join_rel(&parent_rel, name);
        let up = stat_at(&self.upper, &rel).ok();
        let lower_rel = self.lower_path(&rel);
        let low = stat_at(&self.lower, &lower_rel).ok();
        if up.is_none() && low.is_none() {
            return Err(enoent());
        }
        if up.is_some() && up.as_ref().map(|s| s.st_mode & libc::S_IFMT) != Some(libc::S_IFDIR)
            || low.is_some()
                && low.as_ref().map(|s| s.st_mode & libc::S_IFMT) != Some(libc::S_IFDIR)
        {
            return Err(enotdir());
        }
        if self.merged_dir_has_visible_entries(&rel)? {
            return Err(io::Error::from_raw_os_error(libc::ENOTEMPTY));
        }
        if up.is_some() {
            // Only internal markers remain (the visible merged view is empty).
            remove_tree(&self.upper, &rel)?;
        }
        if low.is_some() {
            self.create_whiteout(&parent_rel, name)?;
        }
        let saved = self.overrides.get(&rel).cloned();
        if let Some(id) = self.by_path.get(&rel).copied() {
            if let Some(ino) = self.inodes.get_mut(&id) {
                ino.deleted = true;
                ino.in_upper = false;
                ino.in_lower = false;
                ino.saved = saved.map(|o| (o, ino_for_path(&rel) ^ 0x9e37_79b9_7f4a_7c15 ^ id));
            }
        }
        self.remove_overrides(&rel);
        Ok(())
    }

    fn rename(
        &mut self,
        olddir: u64,
        oldname: &[u8],
        newdir: u64,
        newname: &[u8],
        flags: u32,
    ) -> io::Result<()> {
        let old_parent = self.inode(olddir)?.rel.clone();
        let new_parent = self.inode(newdir)?.rel.clone();
        if is_internal_name(oldname) || is_internal_name(newname) {
            return Err(enoent());
        }
        if flags & libc::RENAME_EXCHANGE != 0 {
            return Err(einval());
        }
        let old_rel = join_rel(&old_parent, oldname);
        let new_rel = join_rel(&new_parent, newname);
        if old_rel == new_rel {
            return Ok(());
        }
        let old_lower = self.lower_path(&old_rel);
        let old_up = stat_at(&self.upper, &old_rel).ok();
        let old_low = stat_at(&self.lower, &old_lower).ok();
        if old_up.is_none() && old_low.is_none() {
            return Err(enoent());
        }
        if flags & libc::RENAME_NOREPLACE != 0 && self.lookup(newdir, newname).is_ok() {
            return Err(io::Error::from_raw_os_error(libc::EEXIST));
        }
        let dest_existed = self.exists_merged(&new_parent, newname);
        let new_lower = self.lower_path(&new_rel);
        let old_is_dir = old_up
            .as_ref()
            .or(old_low.as_ref())
            .map(|st| st.st_mode & libc::S_IFMT == libc::S_IFDIR)
            .unwrap_or(false);

        if old_is_dir {
            if old_up.is_none() {
                // Lower-only directory: create an upper directory at the
                // destination and redirect it to the old lower subtree. This
                // is O(1) metadata instead of copying the whole subtree.
                ensure_upper_dir(self, &new_parent)?;
                self.remove_whiteout(&new_parent, newname)?;
                if let Ok(dst_up) = stat_at(&self.upper, &new_rel) {
                    if dst_up.st_mode & libc::S_IFMT != libc::S_IFDIR {
                        return Err(enotdir());
                    }
                    if open_dir_stream(&self.upper, &new_rel)?.map_or(false, |l| !l.is_empty()) {
                        return Err(io::Error::from_raw_os_error(libc::ENOTEMPTY));
                    }
                    unlink_at(&self.upper, &new_rel, libc::AT_REMOVEDIR)?;
                }
                if dest_existed {
                    if let Ok(dst_low) = stat_at(&self.lower, &new_lower) {
                        if dst_low.st_mode & libc::S_IFMT != libc::S_IFDIR {
                            return Err(enotdir());
                        }
                        if open_dir_stream(&self.lower, &new_lower)?
                            .map_or(false, |l| !l.is_empty())
                        {
                            return Err(io::Error::from_raw_os_error(libc::ENOTEMPTY));
                        }
                    }
                    self.remove_overrides(&new_rel);
                    // Hide an overwritten destination lower directory if the
                    // redirect is ever removed by a later rmdir.
                    self.create_whiteout(&new_parent, newname)?;
                }
                let st = old_low.as_ref().ok_or_else(enoent)?;
                let shown = st.st_mode as u32 & 0o7777;
                let dir_host = host_mode(st.st_mode as u32, true);
                mkdir_at(&self.upper, &new_rel, 0o770)?;
                chmod_at(&self.upper, &new_rel, dir_host)?;
                if old_low.is_some() {
                    self.create_whiteout(&old_parent, oldname)?;
                }
                self.move_inode_path(&old_rel, &new_rel);
                let has_mode_override = self
                    .overrides
                    .get(&new_rel)
                    .map_or(false, |o| o.mode.is_some());
                if !has_mode_override && dir_host & 0o7777 != shown {
                    self.record_override(&new_rel, |o| o.mode = Some(shown))?;
                }
                self.record_redirect(&new_rel, &old_lower)?;
                return Ok(());
            }

            // Upper directory (possibly with a lower half): move the upper
            // tree and keep lower children reachable through a redirect.
            ensure_upper_dir(self, &new_parent)?;
            self.remove_whiteout(&new_parent, newname)?;
            rename_at(&self.upper, &old_rel, &new_rel, flags)?;
            if dest_existed {
                // The destination inode is gone; its metadata must not attach
                // to the source that now occupies the name.
                self.remove_overrides(&new_rel);
            }
            if old_low.is_some() {
                self.create_whiteout(&old_parent, oldname)?;
            }
            self.move_inode_path(&old_rel, &new_rel);
            if old_low
                .as_ref()
                .map(|st| st.st_mode & libc::S_IFMT == libc::S_IFDIR)
                .unwrap_or(false)
            {
                // Preserve lower children of a renamed merged directory via
                // the origin redirect instead of copying them up.
                self.record_redirect(&new_rel, &old_lower)?;
            } else if let Ok(st) = stat_at(&self.lower, &new_lower) {
                // If the destination has a lower half, an upper directory must
                // not merge the old lower children into the moved tree.
                if st.st_mode & libc::S_IFMT == libc::S_IFDIR {
                    let _ = self.mark_opaque(&new_rel);
                }
            }
            return Ok(());
        }

        // Non-directory rename: copy the source up so the merge view owns it
        // before the move.
        if old_up.is_none() {
            self.ensure_upper_for_rel(&old_rel)?;
        }
        ensure_upper_dir(self, &new_parent)?;
        self.remove_whiteout(&new_parent, newname)?;
        rename_at(&self.upper, &old_rel, &new_rel, flags)?;
        if dest_existed {
            // The destination inode is gone; its metadata must not attach to
            // the source that now occupies the name.
            self.remove_overrides(&new_rel);
        }
        if old_low.is_some() {
            self.create_whiteout(&old_parent, oldname)?;
        }
        self.move_inode_path(&old_rel, &new_rel);
        Ok(())
    }

    fn move_inode_path(&mut self, old_rel: &[u8], new_rel: &[u8]) {
        if let Some(id) = self.by_path.remove(old_rel) {
            self.by_path.insert(new_rel.to_vec(), id);
            if let Some(ino) = self.inodes.get_mut(&id) {
                ino.rel = new_rel.to_vec();
            }
        }
        let prefix = {
            let mut p = old_rel.to_vec();
            p.push(b'/');
            p
        };
        let children: Vec<(Vec<u8>, u64)> = self
            .by_path
            .iter()
            .filter(|(k, _)| k.starts_with(&prefix))
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        for (old, id) in children {
            self.by_path.remove(&old);
            let mut new = new_rel.to_vec();
            new.extend_from_slice(&old[old_rel.len()..]);
            self.by_path.insert(new.clone(), id);
            if let Some(ino) = self.inodes.get_mut(&id) {
                ino.rel = new;
            }
        }
        let moved: Vec<(Vec<u8>, Override)> = self
            .overrides
            .iter()
            .filter(|(k, _)| k.starts_with(&prefix) || k.as_slice() == old_rel)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (old, ov) in moved {
            self.overrides.remove(&old);
            let mut new = new_rel.to_vec();
            new.extend_from_slice(&old[old_rel.len()..]);
            // Update the in-memory table before appending any WAL record:
            // append_meta may compact synchronously, and the snapshot must
            // already reflect the moved path.
            self.overrides.insert(new.clone(), ov.clone());
            // Tombstone the old path and persist the override at the new one;
            // moving the in-memory map alone would resurrect the old metadata
            // at the old path after reload.
            self.append_meta(&wal_delete(&old));
            self.append_meta(&wal_meta(&new, &ov));
            for (name, value) in &ov.xattrs {
                self.append_meta(&wal_xattr_set(&new, name, value));
            }
            for name in &ov.xattr_removed {
                self.append_meta(&wal_xattr_remove(&new, name));
            }
            if let Some(lower) = &ov.redirect {
                self.append_meta(&wal_redirect(&new, lower));
            }
        }
    }

    fn link(&mut self, inode: u64, newparent: u64, newname: &[u8]) -> io::Result<Entry> {
        if is_internal_name(newname) {
            return Err(enoent());
        }
        let ino = self.inode(inode)?.clone();
        if ino.kind == libc::S_IFDIR {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
        if !ino.in_upper {
            self.ensure_upper(inode, false)?;
        }
        let new_parent = self.inode(newparent)?.rel.clone();
        if self.exists_merged(&new_parent, newname) {
            return Err(io::Error::from_raw_os_error(libc::EEXIST));
        }
        ensure_upper_dir(self, &new_parent)?;
        self.remove_whiteout(&new_parent, newname)?;
        let new_rel = join_rel(&new_parent, newname);
        let src_rel = ino.rel.clone();
        link_at(&self.upper, &src_rel, &self.upper, &new_rel)?;
        self.copy_override(&src_rel, &new_rel)?;
        self.lookup(newparent, newname)
    }

    fn readlink(&mut self, inode: u64) -> io::Result<Vec<u8>> {
        let ino = self.inode(inode)?.clone();
        if ino.in_upper {
            if let Ok(v) = readlink_at(&self.upper, &ino.rel) {
                return Ok(v);
            }
        }
        let lower_rel = self.lower_path(&ino.rel);
        readlink_at(&self.lower, &lower_rel)
    }

    fn opendir(&mut self, inode: u64) -> io::Result<u64> {
        let ino = self.inode(inode)?.clone();
        if ino.kind != libc::S_IFDIR {
            return Err(enotdir());
        }
        let mut entries = Vec::new();
        let self_ino = ino_for_path(&ino.rel);
        entries.push(OwnedDirEntry {
            name: CString::new(".").unwrap(),
            ino: self_ino,
            type_: libc::DT_DIR as u32,
        });
        let parent_ino = if ino.rel.is_empty() {
            self_ino
        } else {
            let (p, _) = split_rel(&ino.rel)?;
            ino_for_path(p)
        };
        entries.push(OwnedDirEntry {
            name: CString::new("..").unwrap(),
            ino: parent_ino,
            type_: libc::DT_DIR as u32,
        });
        let opaque = self.is_opaque(&ino.rel);
        let mut seen: HashMap<Vec<u8>, (u64, u32)> = HashMap::new();
        if let Some(list) = open_dir_stream(&self.upper, &ino.rel)? {
            for (name, dt) in list {
                if is_internal_name(&name) {
                    continue;
                }
                let child_rel = join_rel(&ino.rel, &name);
                let ino_n = ino_for_path(&child_rel);
                let ty = if dt == libc::DT_UNKNOWN as u32 {
                    stat_at(&self.upper, &child_rel)
                        .map(|st| d_type_from_mode(st.st_mode as u32))
                        .unwrap_or(libc::DT_UNKNOWN as u32)
                } else {
                    dt
                };
                seen.insert(name, (ino_n, ty));
            }
        }
        if !opaque {
            let lower_dir = self.lower_path(&ino.rel);
            if let Some(list) = open_dir_stream(&self.lower, &lower_dir)? {
                for (name, dt) in list {
                    if is_internal_name(&name) || seen.contains_key(&name) {
                        continue;
                    }
                    if self.has_whiteout(&ino.rel, &name) {
                        continue;
                    }
                    let child_rel = join_rel(&ino.rel, &name);
                    let ino_n = ino_for_path(&child_rel);
                    let ty = if dt == libc::DT_UNKNOWN as u32 {
                        let child_lower = join_rel(&lower_dir, &name);
                        stat_at(&self.lower, &child_lower)
                            .map(|st| d_type_from_mode(st.st_mode as u32))
                            .unwrap_or(libc::DT_UNKNOWN as u32)
                    } else {
                        dt
                    };
                    seen.insert(name, (ino_n, ty));
                }
            }
        }
        let mut names: Vec<Vec<u8>> = seen.keys().cloned().collect();
        names.sort();
        for name in names {
            let (ino_n, ty) = seen.remove(&name).unwrap();
            entries.push(OwnedDirEntry {
                name: CString::new(name).map_err(|_| einval())?,
                ino: ino_n,
                type_: ty,
            });
        }
        let local = alloc_ovl_handle_local();
        self.handles.insert(
            local,
            OHandle::Dir {
                entries: Arc::new(entries),
                inode,
            },
        );
        Ok(local)
    }

    fn readdir(&self, handle: u64, offset: u64) -> io::Result<VecDirIter> {
        match self.handles.get(&handle) {
            Some(OHandle::Dir { entries, .. }) => Ok(VecDirIter {
                entries: entries.clone(),
                idx: offset as usize,
            }),
            _ => Err(io::Error::from_raw_os_error(libc::EBADF)),
        }
    }

    fn dir_entries_for_volume(&self) -> io::Result<Vec<OwnedDirEntry>> {
        let vol = &self.volume_dir;
        let vol_st = stat_path(vol)?;
        let mut entries = vec![
            OwnedDirEntry {
                name: CString::new(".").unwrap(),
                ino: vol_st.st_ino,
                type_: libc::DT_DIR as u32,
            },
            OwnedDirEntry {
                name: CString::new("..").unwrap(),
                ino: vol_st.st_ino,
                type_: libc::DT_DIR as u32,
            },
        ];
        for name in ["workspace", "home"] {
            if let Ok(st) = stat_path(&vol.join(name)) {
                entries.push(OwnedDirEntry {
                    name: CString::new(name).unwrap(),
                    ino: st.st_ino,
                    type_: libc::DT_DIR as u32,
                });
            }
        }
        entries.push(OwnedDirEntry {
            name: CString::new("rootfs").unwrap(),
            ino: ino_for_path(b""),
            type_: libc::DT_DIR as u32,
        });
        Ok(entries)
    }
}

fn stat_path(path: &Path) -> io::Result<libc::stat64> {
    let c = CString::new(path.as_os_str().as_bytes()).map_err(|_| einval())?;
    let mut st: libc::stat64 = unsafe { std::mem::zeroed() };
    let r = unsafe {
        libc::lstat(
            c.as_ptr(),
            &mut st as *mut libc::stat64 as *mut libc::stat,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(st)
}

fn read_small_file(path: &Path) -> io::Result<Vec<u8>> {
    let c = CString::new(path.as_os_str().as_bytes()).map_err(|_| einval())?;
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let f = unsafe { File::from_raw_fd(fd) };
    read_small_file_fd(&f)
}

fn read_small_file_fd(mut f: &File) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut take = (&mut f).take(4096u64);
    take.read_to_end(&mut buf)?;
    Ok(buf)
}

fn ensure_upper_dir(ov: &mut Overlay, rel: &[u8]) -> io::Result<()> {
    if rel.is_empty() {
        return Ok(());
    }
    let mut cur: Vec<u8> = Vec::new();
    for comp in rel.split(|&b| b == b'/') {
        if comp.is_empty() {
            continue;
        }
        if !cur.is_empty() {
            cur.push(b'/');
        }
        cur.extend_from_slice(comp);
        match mkdir_at(&ov.upper, &cur, 0o770) {
            Ok(()) => {
                let _ = chmod_at(&ov.upper, &cur, 0o770);
                let lower_cur = ov.lower_path(&cur);
                if let Ok(st) = stat_at(&ov.lower, &lower_cur) {
                    if st.st_mode & libc::S_IFMT == libc::S_IFDIR {
                        let shown = st.st_mode as u32 & 0o7777;
                        let want = host_mode(shown, true);
                        let _ = chmod_at(&ov.upper, &cur, want);
                        let has_mode_override = ov
                            .overrides
                            .get(&cur)
                            .map_or(false, |o| o.mode.is_some());
                        if !has_mode_override && want & 0o7777 != shown {
                            let _ = ov.record_override(&cur, |o| o.mode = Some(shown));
                        }
                    }
                }
            }
            Err(e) if err_is(&e, libc::EEXIST) => {
                let st = stat_at(&ov.upper, &cur)?;
                if st.st_mode & libc::S_IFMT != libc::S_IFDIR {
                    return Err(enotdir());
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn chmod_at(root: &File, rel: &[u8], mode: u32) -> io::Result<()> {
    let f = open_in_root(root, rel, libc::O_PATH, None)?;
    // The /proc/self/fd form follows the magic link to the fd's object, so a
    // symlink inode here would let fchmodat's implicit follow escape the
    // root. Callers only chmod fresh regular files/dirs; enforce it.
    let mut st: libc::stat64 = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstat(
            f.as_raw_fd(),
            &mut st as *mut libc::stat64 as *mut libc::stat,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    // Only a SYMLINK is unsafe here: fchmodat would follow it out of the
    // root. FIFOs/sockets are legitimate mknod targets and are chmod'ed at
    // creation time by mknod_at's caller.
    let fmt = st.st_mode & libc::S_IFMT;
    if fmt == libc::S_IFLNK {
        return Err(eopnotsupp());
    }
    let proc_path = CString::new(format!("/proc/self/fd/{}", f.as_raw_fd())).map_err(|_| einval())?;
    let r = unsafe { libc::fchmodat(libc::AT_FDCWD, proc_path.as_ptr(), mode, 0) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn tmp_name(rel: &[u8]) -> Vec<u8> {
    let (parent, name) = split_rel(rel).unwrap_or((&[], rel));
    let mut out = parent.to_vec();
    if !out.is_empty() {
        out.push(b'/');
    }
    out.extend_from_slice(TMP_PREFIX);
    out.extend_from_slice(format!("{}-{}", std::process::id(), ino_for_path(name)).as_bytes());
    out
}

fn copy_fd(src: &File, dst: &File) -> io::Result<()> {
    loop {
        let n = unsafe {
            libc::syscall(
                libc::SYS_copy_file_range,
                src.as_raw_fd(),
                std::ptr::null_mut::<u64>(),
                dst.as_raw_fd(),
                std::ptr::null_mut::<u64>(),
                1 << 20,
                0u32,
            )
        };
        if n < 0 {
            let e = io::Error::last_os_error();
            if matches!(
                e.raw_os_error(),
                Some(libc::EXDEV)
                    | Some(libc::ENOSYS)
                    | Some(libc::EINVAL)
                    | Some(libc::EOPNOTSUPP)
            ) {
                return copy_fd_fallback(src, dst);
            }
            if e.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(e);
        }
        if n == 0 {
            return Ok(());
        }
    }
}

/// Copy the remaining bytes with plain read/write (no pread64/pwrite64), so
/// the virtio-fs thread seccomp allow-list needs no extra positional-I/O
/// syscalls. Both fds are opened at offset 0 and copy_file_range either
/// copied nothing (the fallback triggers on its first call) or advanced both
/// offsets together before failing.
fn copy_fd_fallback(mut src: &File, mut dst: &File) -> io::Result<()> {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = match src.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        dst.write_all(&buf[..n])?;
    }
}

fn remove_tree(root: &File, rel: &[u8]) -> io::Result<()> {
    let list = open_dir_stream(root, rel)?.unwrap_or_default();
    for (name, _) in list {
        let child = join_rel(rel, &name);
        let st = stat_at(root, &child)?;
        match st.st_mode & libc::S_IFMT {
            libc::S_IFDIR => remove_tree(root, &child)?,
            _ => unlink_at(root, &child, 0)?,
        }
    }
    unlink_at(root, rel, libc::AT_REMOVEDIR)
}

const META_FLAG_UID: u8 = 1 << 0;
const META_FLAG_GID: u8 = 1 << 1;
const META_FLAG_MODE: u8 = 1 << 2;
const META_FLAG_REDIRECT: u8 = 1 << 3;
const META_FLAG_XATTRS: u8 = 1 << 4;
const META_FLAG_XATTR_REMOVED: u8 = 1 << 5;
const META_FLAG_META_MASK: u8 = META_FLAG_UID | META_FLAG_GID | META_FLAG_MODE;
const META_FLAG_ALL: u8 = META_FLAG_META_MASK
    | META_FLAG_REDIRECT
    | META_FLAG_XATTRS
    | META_FLAG_XATTR_REMOVED;

const WAL_SET_META: u8 = 1;
const WAL_SET_XATTR: u8 = 2;
const WAL_REMOVE_XATTR: u8 = 3;
const WAL_DELETE: u8 = 4;
const WAL_REDIRECT: u8 = 5;

struct LoadedMeta {
    overrides: HashMap<Vec<u8>, Override>,
    xattr_bytes: usize,
    appended: u64,
    truncate_to: Option<u64>,
    initialized: bool,
}

struct ReplayOverride {
    ov: Override,
    seq: u64,
}

const fn make_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if crc & 1 != 0 {
                crc = 0xEDB8_8320 ^ (crc >> 1);
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

static CRC32_TABLE: [u32; 256] = make_crc32_table();

/// Standard IEEE 802.3 CRC32 (no external crate, table-driven so cold loads
/// do not pay eight bitwise iterations per byte).
fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        let idx = ((crc ^ u32::from(b)) & 0xff) as usize;
        crc = CRC32_TABLE[idx] ^ (crc >> 8);
    }
    !crc
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    debug_assert!(bytes.len() <= u32::MAX as usize);
    put_u32(out, bytes.len() as u32);
    out.extend_from_slice(bytes);
}

fn read_u8(buf: &[u8], off: &mut usize) -> io::Result<u8> {
    let byte = *buf
        .get(*off)
        .ok_or_else(|| invalid_meta("truncated metadata"))?;
    *off += 1;
    Ok(byte)
}

fn read_u32_le(buf: &[u8], off: &mut usize) -> io::Result<u32> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| invalid_meta("metadata offset overflow"))?;
    let bytes = buf
        .get(*off..end)
        .ok_or_else(|| invalid_meta("truncated metadata"))?;
    *off = end;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_bytes<'a>(buf: &'a [u8], off: &mut usize, max_len: usize) -> io::Result<&'a [u8]> {
    let len = read_u32_le(buf, off)? as usize;
    if len > max_len {
        return Err(invalid_meta("metadata field exceeds its cap"));
    }
    let end = off
        .checked_add(len)
        .ok_or_else(|| invalid_meta("metadata offset overflow"))?;
    let bytes = buf
        .get(*off..end)
        .ok_or_else(|| invalid_meta("truncated metadata field"))?;
    *off = end;
    Ok(bytes)
}

fn invalid_meta(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn valid_meta_path(path: &[u8]) -> bool {
    path.len() <= MAX_PATH_LEN
        && !path.starts_with(b"/")
        && !path.contains(&0)
        && (path.is_empty()
            || path.split(|&b| b == b'/').all(|c| {
                !c.is_empty() && c != b"." && c != b".." && !is_internal_name(c)
            }))
}

fn valid_meta_xattr_name(name: &[u8]) -> bool {
    !name.is_empty() && name.len() <= MAX_XATTR_NAME && !name.contains(&0)
}

fn xattr_entry_bytes(name: &[u8], value: &[u8]) -> usize {
    name.len().saturating_add(value.len()).saturating_add(8)
}

fn override_xattr_bytes(ov: &Override) -> usize {
    let mut total = 0usize;
    for (name, value) in &ov.xattrs {
        total = total.saturating_add(xattr_entry_bytes(name, value));
    }
    for name in &ov.xattr_removed {
        total = total.saturating_add(name.len().saturating_add(4));
    }
    total
}

fn encode_meta_header(snapshot_len: u64, entry_count: u32, snapshot: &[u8]) -> [u8; META_HEADER_LEN] {
    let mut header = [0u8; META_HEADER_LEN];
    header[..8].copy_from_slice(META_MAGIC);
    header[8..16].copy_from_slice(&snapshot_len.to_le_bytes());
    header[16..20].copy_from_slice(&entry_count.to_le_bytes());
    header[20..24].copy_from_slice(&crc32_ieee(snapshot).to_le_bytes());
    let header_crc = crc32_ieee(&header[..24]);
    header[24..28].copy_from_slice(&header_crc.to_le_bytes());
    header
}

fn encode_meta_fields(out: &mut Vec<u8>, rel: &[u8], ov: &Override) {
    put_bytes(out, rel);
    let mut flags = 0u8;
    if ov.uid.is_some() {
        flags |= META_FLAG_UID;
    }
    if ov.gid.is_some() {
        flags |= META_FLAG_GID;
    }
    if ov.mode.is_some() {
        flags |= META_FLAG_MODE;
    }
    out.push(flags);
    if let Some(uid) = ov.uid {
        put_u32(out, uid);
    }
    if let Some(gid) = ov.gid {
        put_u32(out, gid);
    }
    if let Some(mode) = ov.mode {
        put_u32(out, mode);
    }
}

fn decode_meta_fields(
    buf: &[u8],
    off: &mut usize,
) -> io::Result<(Vec<u8>, Option<u32>, Option<u32>, Option<u32>)> {
    let path = read_bytes(buf, off, MAX_PATH_LEN)?;
    if !valid_meta_path(path) {
        return Err(invalid_meta("invalid metadata path"));
    }
    let flags = read_u8(buf, off)?;
    if flags & !META_FLAG_META_MASK != 0 {
        return Err(invalid_meta("invalid metadata flags"));
    }
    let uid = if flags & META_FLAG_UID != 0 {
        Some(read_u32_le(buf, off)?)
    } else {
        None
    };
    let gid = if flags & META_FLAG_GID != 0 {
        Some(read_u32_le(buf, off)?)
    } else {
        None
    };
    let mode = if flags & META_FLAG_MODE != 0 {
        Some(read_u32_le(buf, off)?)
    } else {
        None
    };
    Ok((path.to_vec(), uid, gid, mode))
}

fn encode_snapshot_entry(out: &mut Vec<u8>, rel: &[u8], ov: &Override) {
    put_bytes(out, rel);
    let mut flags = 0u8;
    if ov.uid.is_some() {
        flags |= META_FLAG_UID;
    }
    if ov.gid.is_some() {
        flags |= META_FLAG_GID;
    }
    if ov.mode.is_some() {
        flags |= META_FLAG_MODE;
    }
    if ov.redirect.is_some() {
        flags |= META_FLAG_REDIRECT;
    }
    if !ov.xattrs.is_empty() {
        flags |= META_FLAG_XATTRS;
    }
    if !ov.xattr_removed.is_empty() {
        flags |= META_FLAG_XATTR_REMOVED;
    }
    out.push(flags);
    if let Some(uid) = ov.uid {
        put_u32(out, uid);
    }
    if let Some(gid) = ov.gid {
        put_u32(out, gid);
    }
    if let Some(mode) = ov.mode {
        put_u32(out, mode);
    }
    if let Some(lower) = &ov.redirect {
        put_bytes(out, lower);
    }
    if !ov.xattrs.is_empty() {
        let mut xattrs: Vec<(&Vec<u8>, &Vec<u8>)> = ov.xattrs.iter().collect();
        xattrs.sort_by(|a, b| a.0.cmp(b.0));
        put_u32(out, xattrs.len() as u32);
        for (name, value) in xattrs {
            put_bytes(out, name);
            put_bytes(out, value);
        }
    }
    if !ov.xattr_removed.is_empty() {
        let mut removed: Vec<&Vec<u8>> = ov.xattr_removed.iter().collect();
        removed.sort();
        put_u32(out, removed.len() as u32);
        for name in removed {
            put_bytes(out, name);
        }
    }
}

fn decode_snapshot_entry(
    buf: &[u8],
    off: &mut usize,
    xattr_total: &mut usize,
) -> io::Result<(Vec<u8>, Override)> {
    let path = read_bytes(buf, off, MAX_PATH_LEN)?;
    if !valid_meta_path(path) {
        return Err(invalid_meta("invalid metadata path"));
    }
    let flags = read_u8(buf, off)?;
    if flags & !META_FLAG_ALL != 0 {
        return Err(invalid_meta("invalid metadata flags"));
    }
    let uid = if flags & META_FLAG_UID != 0 {
        Some(read_u32_le(buf, off)?)
    } else {
        None
    };
    let gid = if flags & META_FLAG_GID != 0 {
        Some(read_u32_le(buf, off)?)
    } else {
        None
    };
    let mode = if flags & META_FLAG_MODE != 0 {
        Some(read_u32_le(buf, off)?)
    } else {
        None
    };
    let redirect = if flags & META_FLAG_REDIRECT != 0 {
        let lower = read_bytes(buf, off, MAX_PATH_LEN)?;
        if !valid_redirect_target(lower) {
            return Err(invalid_meta("invalid redirect target"));
        }
        Some(lower.to_vec())
    } else {
        None
    };
    let mut xattrs = HashMap::new();
    if flags & META_FLAG_XATTRS != 0 {
        let count = read_u32_le(buf, off)? as usize;
        if count > buf.len().saturating_sub(*off) / 9 {
            return Err(invalid_meta("invalid xattr count"));
        }
        for _ in 0..count {
            let name = read_bytes(buf, off, MAX_XATTR_NAME)?;
            if !valid_meta_xattr_name(name) {
                return Err(invalid_meta("invalid xattr name"));
            }
            let value = read_bytes(buf, off, MAX_XATTR_VALUE)?;
            if xattrs.insert(name.to_vec(), value.to_vec()).is_some() {
                return Err(invalid_meta("duplicate xattr"));
            }
            *xattr_total = (*xattr_total).saturating_add(xattr_entry_bytes(name, value));
            if *xattr_total > MAX_XATTR_BYTES {
                return Err(invalid_meta("metadata xattr cap exceeded"));
            }
        }
    }
    let mut xattr_removed = HashSet::new();
    if flags & META_FLAG_XATTR_REMOVED != 0 {
        let count = read_u32_le(buf, off)? as usize;
        if count > buf.len().saturating_sub(*off) / 5 {
            return Err(invalid_meta("invalid removed-xattr count"));
        }
        for _ in 0..count {
            let name = read_bytes(buf, off, MAX_XATTR_NAME)?;
            if !valid_meta_xattr_name(name) {
                return Err(invalid_meta("invalid xattr name"));
            }
            if !xattr_removed.insert(name.to_vec()) {
                return Err(invalid_meta("duplicate removed xattr"));
            }
            *xattr_total = (*xattr_total).saturating_add(name.len().saturating_add(4));
            if *xattr_total > MAX_XATTR_BYTES {
                return Err(invalid_meta("metadata xattr cap exceeded"));
            }
        }
    }
    if xattrs.keys().any(|name| xattr_removed.contains(name)) {
        return Err(invalid_meta("xattr is both set and removed"));
    }
    Ok((
        path.to_vec(),
        Override {
            uid,
            gid,
            mode,
            redirect,
            xattrs,
            xattr_removed,
        },
    ))
}

fn wal_meta(rel: &[u8], ov: &Override) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.push(WAL_SET_META);
    encode_meta_fields(&mut payload, rel, ov);
    payload
}

fn wal_xattr_set(rel: &[u8], name: &[u8], value: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.push(WAL_SET_XATTR);
    put_bytes(&mut payload, rel);
    put_bytes(&mut payload, name);
    put_bytes(&mut payload, value);
    payload
}

fn wal_xattr_remove(rel: &[u8], name: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.push(WAL_REMOVE_XATTR);
    put_bytes(&mut payload, rel);
    put_bytes(&mut payload, name);
    payload
}

fn wal_delete(rel: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.push(WAL_DELETE);
    put_bytes(&mut payload, rel);
    payload
}

fn wal_redirect(rel: &[u8], lower: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.push(WAL_REDIRECT);
    put_bytes(&mut payload, rel);
    put_bytes(&mut payload, lower);
    payload
}

fn encode_meta_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(8 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&crc32_ieee(payload).to_le_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn max_covering_tombstone(path: &[u8], tombstones: &HashMap<Vec<u8>, u64>) -> Option<u64> {
    if tombstones.is_empty() {
        return None;
    }
    let mut max = tombstones.get(path).copied();
    let mut end = path.len();
    while let Some(pos) = path[..end].iter().rposition(|&b| b == b'/') {
        if let Some(&seq) = tombstones.get(&path[..pos]) {
            max = Some(max.map_or(seq, |cur| cur.max(seq)));
        }
        end = pos;
    }
    max
}

fn purge_tombstoned(
    out: &mut HashMap<Vec<u8>, ReplayOverride>,
    tombstones: &HashMap<Vec<u8>, u64>,
) {
    out.retain(|path, entry| {
        max_covering_tombstone(path, tombstones).map_or(true, |dseq| dseq <= entry.seq)
    });
}

fn replay_entry_mut<'a>(
    out: &'a mut HashMap<Vec<u8>, ReplayOverride>,
    tombstones: &HashMap<Vec<u8>, u64>,
    path: Vec<u8>,
    seq: u64,
) -> Option<&'a mut ReplayOverride> {
    let stale = out.get(&path).map_or(false, |entry| {
        max_covering_tombstone(&path, tombstones).map_or(false, |dseq| dseq > entry.seq)
    });
    if stale {
        out.remove(&path);
    }
    if !out.contains_key(&path) && out.len() >= MAX_META_ENTRIES {
        purge_tombstoned(out, tombstones);
        if out.len() >= MAX_META_ENTRIES {
            return None;
        }
    }
    Some(
        out.entry(path)
            .or_insert_with(|| ReplayOverride {
                ov: Override::default(),
                seq,
            }),
    )
}

fn apply_wal_payload(
    payload: &[u8],
    out: &mut HashMap<Vec<u8>, ReplayOverride>,
    tombstones: &mut HashMap<Vec<u8>, u64>,
    seq: u64,
) -> io::Result<()> {
    let mut off = 0usize;
    let op = read_u8(payload, &mut off)?;
    match op {
        WAL_SET_META => {
            let (path, uid, gid, mode) = decode_meta_fields(payload, &mut off)?;
            if off != payload.len() {
                return Err(invalid_meta("trailing bytes in metadata record"));
            }
            if let Some(entry) = replay_entry_mut(out, tombstones, path, seq) {
                if uid.is_some() {
                    entry.ov.uid = uid;
                }
                if gid.is_some() {
                    entry.ov.gid = gid;
                }
                if mode.is_some() {
                    entry.ov.mode = mode;
                }
                entry.seq = seq;
            }
            Ok(())
        }
        WAL_SET_XATTR => {
            let path = read_bytes(payload, &mut off, MAX_PATH_LEN)?;
            if !valid_meta_path(path) {
                return Err(invalid_meta("invalid metadata path"));
            }
            let name = read_bytes(payload, &mut off, MAX_XATTR_NAME)?;
            if !valid_meta_xattr_name(name) {
                return Err(invalid_meta("invalid xattr name"));
            }
            let value = read_bytes(payload, &mut off, MAX_XATTR_VALUE)?;
            if off != payload.len() {
                return Err(invalid_meta("trailing bytes in metadata record"));
            }
            let path = path.to_vec();
            if let Some(entry) = replay_entry_mut(out, tombstones, path, seq) {
                entry.ov.xattrs.insert(name.to_vec(), value.to_vec());
                entry.ov.xattr_removed.remove(name);
                entry.seq = seq;
            }
            Ok(())
        }
        WAL_REMOVE_XATTR => {
            let path = read_bytes(payload, &mut off, MAX_PATH_LEN)?;
            if !valid_meta_path(path) {
                return Err(invalid_meta("invalid metadata path"));
            }
            let name = read_bytes(payload, &mut off, MAX_XATTR_NAME)?;
            if !valid_meta_xattr_name(name) {
                return Err(invalid_meta("invalid xattr name"));
            }
            if off != payload.len() {
                return Err(invalid_meta("trailing bytes in metadata record"));
            }
            let path = path.to_vec();
            if let Some(entry) = replay_entry_mut(out, tombstones, path, seq) {
                entry.ov.xattrs.remove(name);
                entry.ov.xattr_removed.insert(name.to_vec());
                entry.seq = seq;
            }
            Ok(())
        }
        WAL_DELETE => {
            let path = read_bytes(payload, &mut off, MAX_PATH_LEN)?;
            if !valid_meta_path(path) {
                return Err(invalid_meta("invalid metadata path"));
            }
            if off != payload.len() {
                return Err(invalid_meta("trailing bytes in metadata record"));
            }
            tombstones
                .entry(path.to_vec())
                .and_modify(|cur| *cur = (*cur).max(seq))
                .or_insert(seq);
            Ok(())
        }
        WAL_REDIRECT => {
            let path = read_bytes(payload, &mut off, MAX_PATH_LEN)?;
            if !valid_meta_path(path) {
                return Err(invalid_meta("invalid metadata path"));
            }
            let lower = read_bytes(payload, &mut off, MAX_PATH_LEN)?;
            if !valid_redirect_target(lower) {
                return Err(invalid_meta("invalid redirect target"));
            }
            if off != payload.len() {
                return Err(invalid_meta("trailing bytes in metadata record"));
            }
            let path = path.to_vec();
            if let Some(entry) = replay_entry_mut(out, tombstones, path, seq) {
                entry.ov.redirect = Some(lower.to_vec());
                entry.seq = seq;
            }
            Ok(())
        }
        _ => Err(invalid_meta("unknown metadata WAL operation")),
    }
}

fn load_meta(meta: &File) -> io::Result<LoadedMeta> {
    let mut f = meta.try_clone()?.take(MAX_META_FILE_BYTES + 1);
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_META_FILE_BYTES {
        return Err(invalid_meta("metadata file exceeds the load cap"));
    }
    // An empty file gets its header lazily on the first append.
    if buf.is_empty() {
        return Ok(LoadedMeta {
            overrides: HashMap::new(),
            xattr_bytes: 0,
            appended: 0,
            truncate_to: None,
            initialized: false,
        });
    }
    // A crash during the first header write can leave only a prefix of the
    // canonical empty header. Treat that as an empty metadata file and
    // truncate it before the next append.
    if buf.len() < META_HEADER_LEN {
        if encode_meta_header(0, 0, &[]).starts_with(&buf) {
            return Ok(LoadedMeta {
                overrides: HashMap::new(),
                xattr_bytes: 0,
                appended: 0,
                truncate_to: Some(0),
                initialized: false,
            });
        }
        return Err(invalid_meta("truncated metadata header"));
    }
    if &buf[..8] != &META_MAGIC[..] {
        return Err(invalid_meta("unrecognized .sandswap-meta format"));
    }
    let header_crc = u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]);
    if crc32_ieee(&buf[..24]) != header_crc {
        return Err(invalid_meta("metadata header CRC mismatch"));
    }
    let snapshot_len = u64::from_le_bytes([
        buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
    ]);
    let entry_count = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
    let snapshot_crc = u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]);
    if snapshot_len > MAX_SNAPSHOT_BYTES {
        return Err(invalid_meta("metadata snapshot exceeds the cap"));
    }
    if entry_count as usize > MAX_META_ENTRIES {
        return Err(invalid_meta("metadata entry count exceeds the cap"));
    }
    let snap_len = snapshot_len as usize;
    let snap_end = META_HEADER_LEN
        .checked_add(snap_len)
        .ok_or_else(|| invalid_meta("metadata snapshot length overflow"))?;
    if snap_end > buf.len() {
        return Err(invalid_meta("metadata snapshot is truncated"));
    }
    let snapshot = &buf[META_HEADER_LEN..snap_end];
    if crc32_ieee(snapshot) != snapshot_crc {
        return Err(invalid_meta("metadata snapshot CRC mismatch"));
    }
    let mut replay =
        HashMap::with_capacity((entry_count as usize).min(snapshot.len() / 5));
    let mut off = 0usize;
    let mut snapshot_xattr_bytes = 0usize;
    for _ in 0..entry_count {
        let (path, ov) =
            decode_snapshot_entry(snapshot, &mut off, &mut snapshot_xattr_bytes)?;
        if replay
            .insert(path, ReplayOverride { ov, seq: 0 })
            .is_some()
        {
            return Err(invalid_meta("duplicate metadata path in snapshot"));
        }
    }
    if off != snapshot.len() {
        return Err(invalid_meta("trailing bytes in metadata snapshot"));
    }

    let wal = &buf[snap_end..];
    let mut tombstones: HashMap<Vec<u8>, u64> = HashMap::new();
    let mut wal_off = 0usize;
    let mut valid_end = 0usize;
    let mut seq = 0u64;
    while wal_off < wal.len() {
        if wal.len() - wal_off < 8 {
            break;
        }
        let len = u32::from_le_bytes([
            wal[wal_off],
            wal[wal_off + 1],
            wal[wal_off + 2],
            wal[wal_off + 3],
        ]) as usize;
        let crc = u32::from_le_bytes([
            wal[wal_off + 4],
            wal[wal_off + 5],
            wal[wal_off + 6],
            wal[wal_off + 7],
        ]);
        if len == 0 || len > MAX_META_RECORD_BYTES {
            return Err(invalid_meta("invalid metadata WAL frame length"));
        }
        let frame_end = wal_off
            .checked_add(8)
            .and_then(|v| v.checked_add(len))
            .ok_or_else(|| invalid_meta("metadata WAL frame overflow"))?;
        if frame_end > wal.len() {
            break;
        }
        let payload = &wal[wal_off + 8..frame_end];
        if crc32_ieee(payload) != crc {
            return Err(invalid_meta("metadata WAL CRC mismatch"));
        }
        seq = seq
            .checked_add(1)
            .ok_or_else(|| invalid_meta("metadata WAL sequence overflow"))?;
        apply_wal_payload(payload, &mut replay, &mut tombstones, seq)?;
        wal_off = frame_end;
        valid_end = wal_off;
    }
    if !tombstones.is_empty() {
        purge_tombstoned(&mut replay, &tombstones);
    }
    let mut overrides = HashMap::with_capacity(replay.len());
    let mut total = 0usize;
    for (path, entry) in replay {
        total = total.saturating_add(override_xattr_bytes(&entry.ov));
        overrides.insert(path, entry.ov);
    }
    if total > MAX_XATTR_BYTES {
        return Err(invalid_meta("metadata xattr cap exceeded"));
    }
    let truncate_to = if valid_end < wal.len() {
        Some((snap_end + valid_end) as u64)
    } else {
        None
    };
    Ok(LoadedMeta {
        overrides,
        xattr_bytes: total,
        appended: valid_end as u64,
        truncate_to,
        initialized: true,
    })
}

fn reply_xattr(value: &[u8], size: u32) -> io::Result<GetxattrReply> {
    if size == 0 {
        return Ok(GetxattrReply::Count(value.len() as u32));
    }
    if (size as usize) < value.len() {
        return Err(io::Error::from_raw_os_error(libc::ERANGE));
    }
    Ok(GetxattrReply::Value(value.to_vec()))
}

fn xattr_len(fd: libc::c_int, name: &[u8]) -> Option<usize> {
    let cname = CString::new(name.to_vec()).ok()?;
    let n = unsafe { libc::fgetxattr(fd, cname.as_ptr(), std::ptr::null_mut(), 0) };
    if n < 0 {
        None
    } else {
        Some(n as usize)
    }
}

fn fd_get_xattr(fd: libc::c_int, name: &[u8], size: u32) -> io::Result<GetxattrReply> {
    let cname = CString::new(name.to_vec()).map_err(|_| einval())?;
    let len = unsafe { libc::fgetxattr(fd, cname.as_ptr(), std::ptr::null_mut(), 0) };
    if len < 0 {
        let e = io::Error::last_os_error();
        // A permission failure reading a host xattr is reported as ENODATA:
        // the guest must not learn about host-side security metadata it may
        // not read.
        if matches!(
            e.raw_os_error(),
            Some(libc::EPERM) | Some(libc::EACCES) | Some(libc::EOPNOTSUPP)
        ) {
            return Err(enodata());
        }
        return Err(if e.raw_os_error() == Some(libc::ENODATA) {
            io::Error::from_raw_os_error(libc::ENODATA)
        } else {
            e
        });
    }
    if size == 0 {
        return Ok(GetxattrReply::Count(len as u32));
    }
    if (size as usize) < len as usize {
        return Err(io::Error::from_raw_os_error(libc::ERANGE));
    }
    let mut buf = vec![0u8; len as usize];
    let r = unsafe {
        libc::fgetxattr(
            fd,
            cname.as_ptr(),
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    buf.truncate(r as usize);
    Ok(GetxattrReply::Value(buf))
}

fn fd_list_xattrs(fd: libc::c_int) -> io::Result<Vec<Vec<u8>>> {
    let len = unsafe { libc::flistxattr(fd, std::ptr::null_mut(), 0) };
    if len < 0 {
        let e = io::Error::last_os_error();
        if matches!(e.raw_os_error(), Some(libc::EOPNOTSUPP)) {
            return Ok(Vec::new());
        }
        return Err(e);
    }
    if len == 0 {
        return Ok(Vec::new());
    }
    let mut buf = vec![0u8; len as usize];
    let r = unsafe { libc::flistxattr(fd, buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    buf.truncate(r as usize);
    Ok(buf
        .split(|&b| b == 0)
        .filter(|n| !n.is_empty())
        .map(|n| n.to_vec())
        .collect())
}

impl FileSystem for SandswapFs {
    type Inode = u64;
    type Handle = u64;
    type DirIter = SandswapDirIter;

    fn init(&self, capable: FsOptions) -> io::Result<FsOptions> {
        self.inner.init(capable)
    }

    fn destroy(&self) {
        self.overlay_active
            .store(false, std::sync::atomic::Ordering::Release);
        if let Ok(mut st) = self.state.lock() {
            if let Some(ov) = st.overlay.as_mut() {
                ov.sync_meta();
            }
            st.overlay = None;
            st.volume_root = None;
        }
        self.volume_root_ino.store(0, Ordering::Release);
        self.inner.destroy();
    }

    fn get_root_ino(&self) -> io::Result<u64> {
        self.inner.get_root_ino()
    }

    fn revoke_agent_state(&self) {
        self.overlay_active
            .store(false, std::sync::atomic::Ordering::Release);
        self.inner.revoke_agent_state();
        if let Ok(mut st) = self.state.lock() {
            if let Some(ov) = st.overlay.as_mut() {
                // Persist the session's metadata before the tenant view is
                // dropped (the next attach may be on another node).
                ov.sync_meta();
            }
            st.overlay = None;
            st.volume_root = None;
        }
        self.volume_root_ino.store(0, Ordering::Release);
    }

    fn agent_reference_count(&self) -> (u64, u64) {
        let (h, i) = self.inner.agent_reference_count();
        let st = match self.state.lock() {
            Ok(s) => s,
            Err(_) => return (h, i),
        };
        let Some(ov) = st.overlay.as_ref() else {
            return (h, i);
        };
        let inode_refs = ov.inodes.values().filter(|v| v.lookup > 0).count() as u64;
        (h + ov.handles.len() as u64, i + inode_refs)
    }

    fn prepare_overlay(&self, volume_dir: &Path) -> io::Result<Arc<PreparedOverlay>> {
        // Build WITHOUT the root-filter or state lock: opening the upper and
        // loading/replaying the binary metadata snapshot/WAL must not block
        // root lookups or the outgoing tenant's teardown. The returned handle
        // is not visible to requests until install_overlay publishes it;
        // dropping it discards the prepared backend with no global state.
        let ov = Overlay::from_volume_dir_verified(volume_dir)?;
        Ok(Arc::new(PreparedOverlay {
            volume_dir: volume_dir.to_path_buf(),
            template_ref: ov.template_ref.clone(),
            overlay: Mutex::new(Some(ov)),
        }))
    }

    fn install_overlay(
        &self,
        prepared: Arc<PreparedOverlay>,
        volume_dir: &Path,
    ) -> io::Result<()> {
        if prepared.volume_dir != volume_dir {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        // The volume may have been re-stamped between preparation and this
        // activation (the preparation window is outside the filter lock).
        // Re-check the marker under the caller's lock and refuse to install a
        // backend whose lower/upper belong to the previous generation.
        let marker = read_small_file(&volume_dir.join(".template"))?;
        let marker = String::from_utf8_lossy(&marker).trim().to_string();
        if marker != prepared.template_ref {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "template marker changed between overlay preparation and activation: {:?} != {:?}",
                    marker, prepared.template_ref
                ),
            ));
        }
        let ov = prepared
            .overlay
            .lock()
            .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?
            .take()
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EIO))?;
        let mut st = self
            .state
            .lock()
            .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
        st.overlay = Some(ov);
        st.volume_root = None;
        drop(st);
        self.volume_root_ino.store(0, Ordering::Release);
        self.overlay_active
            .store(true, std::sync::atomic::Ordering::Release);
        Ok(())
    }

    fn lookup(
        &self,
        ctx: Context,
        parent: u64,
        name: &Name<'_>,
        f_info: Option<FilterEntry>,
    ) -> io::Result<Entry> {
        // Flat/read-only-overlay shares have no backend: skip the state lock
        // on the hot lookup path entirely.
        if !self
            .overlay_active
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return self.inner.lookup(ctx, parent, name, f_info);
        }
        if Self::is_overlay_ino(parent) {
            let mut st = self
                .state
                .lock()
                .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
            let ov = st
                .overlay
                .as_mut()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))?;
            return ov.lookup(parent, name.as_c_str().to_bytes());
        }
        let mut st = self
            .state
            .lock()
            .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
        if parent == ROOT_ID && f_info.is_some() {
            let entry = self.inner.lookup(ctx, parent, name, f_info)?;
            st.volume_root = Some(entry.inode);
            self.volume_root_ino.store(entry.inode, Ordering::Release);
            return Ok(entry);
        }
        if let (Some(vr), Some(ov)) = (st.volume_root, st.overlay.as_mut()) {
            if parent == vr {
                let n = name.as_c_str().to_bytes();
                if n == b"rootfs" {
                    return ov.root_entry();
                }
                if is_hidden_volume_entry(n) {
                    return Err(enoent());
                }
            }
        }
        drop(st);
        self.inner.lookup(ctx, parent, name, f_info)
    }

    fn forget(&self, ctx: Context, inode: u64, count: u64) {
        if Self::is_overlay_ino(inode) {
            if let Ok(mut st) = self.state.lock() {
                if let Some(ov) = st.overlay.as_mut() {
                    if let Some(ino) = ov.inodes.get_mut(&inode) {
                        ino.lookup = ino.lookup.saturating_sub(count);
                        if ino.lookup == 0 {
                            let rel = ino.rel.clone();
                            ov.inodes.remove(&inode);
                            if ov.by_path.get(&rel) == Some(&inode) {
                                ov.by_path.remove(&rel);
                            }
                        }
                    }
                }
            }
            return;
        }
        self.inner.forget(ctx, inode, count);
    }

    fn batch_forget(&self, ctx: Context, requests: Vec<(u64, u64)>) {
        for (ino, count) in requests {
            self.forget(ctx, ino, count);
        }
    }

    fn getattr(
        &self,
        ctx: Context,
        inode: u64,
        handle: Option<u64>,
    ) -> io::Result<(libc::stat64, Duration)> {
        if Self::is_overlay_ino(inode) {
            let mut st = self
                .state
                .lock()
                .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
            let ov = st
                .overlay
                .as_mut()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))?;
            let h = handle.map(Self::inner_handle);
            return ov.getattr(inode, h);
        }
        self.inner.getattr(ctx, inode, handle)
    }

    fn setattr(
        &self,
        ctx: Context,
        inode: u64,
        attr: libc::stat64,
        handle: Option<u64>,
        valid: SetattrValid,
    ) -> io::Result<(libc::stat64, Duration)> {
        if Self::is_overlay_ino(inode) {
            let mut st = self
                .state
                .lock()
                .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
            let ov = st
                .overlay
                .as_mut()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))?;
            let h = handle.map(Self::inner_handle);
            return ov.setattr(inode, attr, h, valid);
        }
        self.inner.setattr(ctx, inode, attr, handle, valid)
    }

    fn readlink(&self, ctx: Context, inode: u64) -> io::Result<Vec<u8>> {
        if Self::is_overlay_ino(inode) {
            let mut st = self
                .state
                .lock()
                .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
            let ov = st
                .overlay
                .as_mut()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))?;
            return ov.readlink(inode);
        }
        self.inner.readlink(ctx, inode)
    }

    fn symlink(
        &self,
        ctx: Context,
        linkname: &CStr,
        parent: u64,
        name: &Name<'_>,
        extensions: Extensions,
    ) -> io::Result<Entry> {
        if self.volume_control_denied(parent, name) {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
        if Self::is_overlay_ino(parent) {
            let mut st = self
                .state
                .lock()
                .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
            let ov = st
                .overlay
                .as_mut()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))?;
            return ov.symlink(
                parent,
                name.as_c_str().to_bytes(),
                linkname,
                ctx.uid,
                ctx.gid,
            );
        }
        self.inner.symlink(ctx, linkname, parent, name, extensions)
    }

    fn mknod(
        &self,
        ctx: Context,
        inode: u64,
        name: &Name<'_>,
        mode: u32,
        rdev: u32,
        umask: u32,
        extensions: Extensions,
    ) -> io::Result<Entry> {
        if self.volume_control_denied(inode, name) {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
        if Self::is_overlay_ino(inode) {
            let mut st = self
                .state
                .lock()
                .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
            let ov = st
                .overlay
                .as_mut()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))?;
            return ov.mknod(
                inode,
                name.as_c_str().to_bytes(),
                mode,
                rdev,
                umask,
                ctx.uid,
                ctx.gid,
            );
        }
        self.inner.mknod(ctx, inode, name, mode, rdev, umask, extensions)
    }

    fn mkdir(
        &self,
        ctx: Context,
        parent: u64,
        name: &Name<'_>,
        mode: u32,
        umask: u32,
        extensions: Extensions,
    ) -> io::Result<Entry> {
        if self.volume_control_denied(parent, name) {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
        if Self::is_overlay_ino(parent) {
            let mut st = self
                .state
                .lock()
                .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
            let ov = st
                .overlay
                .as_mut()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))?;
            return ov.mkdir(
                parent,
                name.as_c_str().to_bytes(),
                mode,
                umask,
                ctx.uid,
                ctx.gid,
            );
        }
        self.inner.mkdir(ctx, parent, name, mode, umask, extensions)
    }

    fn unlink(&self, ctx: Context, parent: u64, name: &Name<'_>) -> io::Result<()> {
        if self.volume_control_denied(parent, name) {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
        if Self::is_overlay_ino(parent) {
            let mut st = self
                .state
                .lock()
                .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
            let ov = st
                .overlay
                .as_mut()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))?;
            return ov.unlink(parent, name.as_c_str().to_bytes());
        }
        self.inner.unlink(ctx, parent, name)
    }

    fn rmdir(&self, ctx: Context, parent: u64, name: &Name<'_>) -> io::Result<()> {
        if self.volume_control_denied(parent, name) {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
        if Self::is_overlay_ino(parent) {
            let mut st = self
                .state
                .lock()
                .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
            let ov = st
                .overlay
                .as_mut()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))?;
            return ov.rmdir(parent, name.as_c_str().to_bytes());
        }
        self.inner.rmdir(ctx, parent, name)
    }

    fn rename(
        &self,
        ctx: Context,
        olddir: u64,
        oldname: &Name<'_>,
        newdir: u64,
        newname: &Name<'_>,
        flags: u32,
    ) -> io::Result<()> {
        if self.volume_control_denied(olddir, oldname)
            || self.volume_control_denied(newdir, newname)
        {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
        let old_ovl = Self::is_overlay_ino(olddir);
        let new_ovl = Self::is_overlay_ino(newdir);
        if old_ovl && new_ovl {
            let mut st = self
                .state
                .lock()
                .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
            let ov = st
                .overlay
                .as_mut()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))?;
            return ov.rename(
                olddir,
                oldname.as_c_str().to_bytes(),
                newdir,
                newname.as_c_str().to_bytes(),
                flags,
            );
        }
        if !old_ovl && !new_ovl {
            return self.inner.rename(ctx, olddir, oldname, newdir, newname, flags);
        }
        Err(exdev())
    }

    fn link(
        &self,
        ctx: Context,
        inode: u64,
        newparent: u64,
        newname: &Name<'_>,
    ) -> io::Result<Entry> {
        if self.volume_control_denied(newparent, newname) {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
        let src_ovl = Self::is_overlay_ino(inode);
        let dst_ovl = Self::is_overlay_ino(newparent);
        if src_ovl && dst_ovl {
            let mut st = self
                .state
                .lock()
                .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
            let ov = st
                .overlay
                .as_mut()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))?;
            return ov.link(inode, newparent, newname.as_c_str().to_bytes());
        }
        if !src_ovl && !dst_ovl {
            return self.inner.link(ctx, inode, newparent, newname);
        }
        Err(exdev())
    }

    fn open(
        &self,
        ctx: Context,
        inode: u64,
        kill_priv: bool,
        flags: u32,
    ) -> io::Result<(Option<u64>, OpenOptions)> {
        if Self::is_overlay_ino(inode) {
            let mut st = self
                .state
                .lock()
                .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
            let ov = st
                .overlay
                .as_mut()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))?;
            let _ = kill_priv;
            let (h, opts) = ov.open_file(inode, flags)?;
            return Ok((h.map(|l| OVL_BIT | l), opts));
        }
        if self.overlay_active.load(Ordering::Acquire) {
            let vr = self.volume_root_ino.load(Ordering::Acquire);
            if vr != 0 && inode == vr {
                // FUSE directories are opened via OPENDIR (synthetic view);
                // a raw OPEN on the volume-root directory would mint an inner
                // PassthroughFs handle that bypasses hidden-name filtering.
                return Err(eisdir());
            }
        }
        self.inner.open(ctx, inode, kill_priv, flags)
    }

    fn create(
        &self,
        ctx: Context,
        parent: u64,
        name: &Name<'_>,
        mode: u32,
        kill_priv: bool,
        flags: u32,
        umask: u32,
        extensions: Extensions,
    ) -> io::Result<(Entry, Option<u64>, OpenOptions)> {
        if self.volume_control_denied(parent, name) {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
        if Self::is_overlay_ino(parent) {
            let mut st = self
                .state
                .lock()
                .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
            let ov = st
                .overlay
                .as_mut()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))?;
            let _ = kill_priv;
            let (entry, h, opts) =
                ov.create(
                    parent,
                    name.as_c_str().to_bytes(),
                    mode,
                    flags,
                    umask,
                    ctx.uid,
                    ctx.gid,
                )?;
            return Ok((entry, h.map(|l| OVL_BIT | l), opts));
        }
        self.inner
            .create(ctx, parent, name, mode, kill_priv, flags, umask, extensions)
    }

    fn read<W: crate::filesystem::ZeroCopyWriter>(
        &self,
        ctx: Context,
        inode: u64,
        handle: u64,
        w: W,
        size: u32,
        offset: u64,
        lock_owner: Option<u64>,
        flags: u32,
    ) -> io::Result<usize> {
        if Self::is_overlay_handle(handle) {
            // Clone the fd under the state lock, then do the I/O outside it:
            // a large or slow read must not serialize every other overlay
            // request or block the agent-switch revoke.
            let file = {
                let st = self
                    .state
                    .lock()
                    .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
                let ov = st
                    .overlay
                    .as_ref()
                    .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))?;
                let h = Self::inner_handle(handle);
                let OHandle::File { file, inode: h_inode } = ov
                    .handles
                    .get(&h)
                    .ok_or_else(|| io::Error::from_raw_os_error(libc::EBADF))?
                else {
                    return Err(io::Error::from_raw_os_error(libc::EISDIR));
                };
                if *h_inode != inode {
                    return Err(io::Error::from_raw_os_error(libc::EBADF));
                }
                file.try_clone()?
            };
            let mut w = w;
            return w.write_from(&file, size as usize, offset);
        }
        self.inner
            .read(ctx, inode, handle, w, size, offset, lock_owner, flags)
    }

    fn write<R: crate::filesystem::ZeroCopyReader>(
        &self,
        ctx: Context,
        inode: u64,
        handle: u64,
        r: R,
        size: u32,
        offset: u64,
        lock_owner: Option<u64>,
        delayed_write: bool,
        kill_priv: bool,
        flags: u32,
    ) -> io::Result<usize> {
        if Self::is_overlay_handle(handle) {
            // Same as read: clone under the lock, write outside it.
            let file = {
                let st = self
                    .state
                    .lock()
                    .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
                let ov = st
                    .overlay
                    .as_ref()
                    .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))?;
                let h = Self::inner_handle(handle);
                let OHandle::File { file, inode: h_inode } = ov
                    .handles
                    .get(&h)
                    .ok_or_else(|| io::Error::from_raw_os_error(libc::EBADF))?
                else {
                    return Err(io::Error::from_raw_os_error(libc::EISDIR));
                };
                if *h_inode != inode {
                    return Err(io::Error::from_raw_os_error(libc::EBADF));
                }
                file.try_clone()?
            };
            let _ = kill_priv;
            let is_append = flags & libc::O_APPEND as u32 != 0;
            let wflags = (!delayed_write && is_append).then_some(oslib::WritevFlags::RWF_APPEND);
            let mut r = r;
            return r.read_to(&file, size as usize, offset, wflags);
        }
        self.inner.write(
            ctx,
            inode,
            handle,
            r,
            size,
            offset,
            lock_owner,
            delayed_write,
            kill_priv,
            flags,
        )
    }

    fn flush(
        &self,
        ctx: Context,
        inode: u64,
        handle: u64,
        lock_owner: u64,
    ) -> io::Result<()> {
        if Self::is_overlay_handle(handle) {
            return Ok(());
        }
        self.inner.flush(ctx, inode, handle, lock_owner)
    }

    fn fsync(
        &self,
        ctx: Context,
        inode: u64,
        datasync: bool,
        handle: u64,
    ) -> io::Result<()> {
        if Self::is_overlay_handle(handle) {
            let (file, meta) = {
                let st = self
                    .state
                    .lock()
                    .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
                let ov = st
                    .overlay
                    .as_ref()
                    .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))?;
                let h = Self::inner_handle(handle);
                let OHandle::File { file, inode: h_inode } = ov
                    .handles
                    .get(&h)
                    .ok_or_else(|| io::Error::from_raw_os_error(libc::EBADF))?
                else {
                    return Err(io::Error::from_raw_os_error(libc::EISDIR));
                };
                if *h_inode != inode {
                    return Err(io::Error::from_raw_os_error(libc::EBADF));
                }
                (file.try_clone()?, ov.meta.try_clone()?)
            };
            let r = unsafe {
                if datasync {
                    libc::fdatasync(file.as_raw_fd())
                } else {
                    libc::fsync(file.as_raw_fd())
                }
            };
            if r < 0 {
                return Err(io::Error::last_os_error());
            }
            // A guest fsync persists this file's virtual metadata too, so the
            // mode/owner/xattr records survive a crash or another node's
            // attach.
            let _ = unsafe { libc::fdatasync(meta.as_raw_fd()) };
            return Ok(());
        }
        self.inner.fsync(ctx, inode, datasync, handle)
    }

    fn fallocate(
        &self,
        ctx: Context,
        inode: u64,
        handle: u64,
        mode: u32,
        offset: u64,
        length: u64,
    ) -> io::Result<()> {
        if Self::is_overlay_handle(handle) {
            let st = self
                .state
                .lock()
                .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
            let ov = st
                .overlay
                .as_ref()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))?;
            let h = Self::inner_handle(handle);
            let OHandle::File { file, inode: h_inode } = ov
                .handles
                .get(&h)
                .ok_or_else(|| io::Error::from_raw_os_error(libc::EBADF))?
            else {
                return Err(io::Error::from_raw_os_error(libc::EISDIR));
            };
            if *h_inode != inode {
                return Err(io::Error::from_raw_os_error(libc::EBADF));
            }
            let r = unsafe {
                libc::fallocate(
                    file.as_raw_fd(),
                    mode as i32,
                    offset as libc::off_t,
                    length as libc::off_t,
                )
            };
            if r < 0 {
                return Err(io::Error::last_os_error());
            }
            return Ok(());
        }
        self.inner
            .fallocate(ctx, inode, handle, mode, offset, length)
    }

    fn release(
        &self,
        ctx: Context,
        inode: u64,
        flags: u32,
        handle: u64,
        flush: bool,
        flock_release: bool,
        lock_owner: Option<u64>,
    ) -> io::Result<()> {
        if Self::is_overlay_handle(handle) {
            if let Ok(mut st) = self.state.lock() {
                if let Some(ov) = st.overlay.as_mut() {
                    let h = Self::inner_handle(handle);
                    let matches = match ov.handles.get(&h) {
                        Some(OHandle::File { inode: h_inode, .. })
                        | Some(OHandle::Dir { inode: h_inode, .. }) => *h_inode == inode,
                        None => true,
                    };
                    if !matches {
                        return Err(io::Error::from_raw_os_error(libc::EBADF));
                    }
                    ov.handles.remove(&h);
                }
            }
            return Ok(());
        }
        self.inner
            .release(ctx, inode, flags, handle, flush, flock_release, lock_owner)
    }

    fn statfs(&self, ctx: Context, inode: u64) -> io::Result<libc::statvfs64> {
        if Self::is_overlay_ino(inode) {
            let st = self
                .state
                .lock()
                .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
            let ov = st
                .overlay
                .as_ref()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))?;
            if !ov.inodes.contains_key(&inode) {
                return Err(io::Error::from_raw_os_error(libc::EBADF));
            }
            return Ok(synthetic_statfs());
        }
        self.inner.statfs(ctx, inode)
    }


    fn lseek(
        &self,
        ctx: Context,
        inode: u64,
        handle: u64,
        offset: u64,
        whence: u32,
    ) -> io::Result<u64> {
        if Self::is_overlay_handle(handle) {
            let st = self
                .state
                .lock()
                .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
            let ov = st
                .overlay
                .as_ref()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))?;
            let h = Self::inner_handle(handle);
            let OHandle::File { file, inode: h_inode } = ov
                .handles
                .get(&h)
                .ok_or_else(|| io::Error::from_raw_os_error(libc::EBADF))?
            else {
                return Err(io::Error::from_raw_os_error(libc::EISDIR));
            };
            if *h_inode != inode {
                return Err(io::Error::from_raw_os_error(libc::EBADF));
            }
            let r = unsafe {
                libc::lseek(
                    file.as_raw_fd(),
                    offset as libc::off_t,
                    whence as libc::c_int,
                )
            };
            if r < 0 {
                return Err(io::Error::last_os_error());
            }
            return Ok(r as u64);
        }
        self.inner.lseek(ctx, inode, handle, offset, whence)
    }

    #[allow(clippy::too_many_arguments)]
    fn copyfilerange(
        &self,
        ctx: Context,
        inode_in: u64,
        handle_in: u64,
        offset_in: u64,
        inode_out: u64,
        handle_out: u64,
        offset_out: u64,
        len: u64,
        flags: u64,
    ) -> io::Result<usize> {
        let in_ovl = Self::is_overlay_handle(handle_in);
        let out_ovl = Self::is_overlay_handle(handle_out);
        if in_ovl && out_ovl {
            if flags != 0 {
                return Err(einval());
            }
            let st = self
                .state
                .lock()
                .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
            let ov = st
                .overlay
                .as_ref()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))?;
            let hi = Self::inner_handle(handle_in);
            let ho = Self::inner_handle(handle_out);
            let OHandle::File { file: fi, inode: h_inode_in } = ov
                .handles
                .get(&hi)
                .ok_or_else(|| io::Error::from_raw_os_error(libc::EBADF))?
            else {
                return Err(io::Error::from_raw_os_error(libc::EISDIR));
            };
            let OHandle::File { file: fo, inode: h_inode_out } = ov
                .handles
                .get(&ho)
                .ok_or_else(|| io::Error::from_raw_os_error(libc::EBADF))?
            else {
                return Err(io::Error::from_raw_os_error(libc::EISDIR));
            };
            if *h_inode_in != inode_in || *h_inode_out != inode_out {
                return Err(io::Error::from_raw_os_error(libc::EBADF));
            }
            let mut off_in = offset_in as libc::loff_t;
            let mut off_out = offset_out as libc::loff_t;
            let r = unsafe {
                libc::syscall(
                    libc::SYS_copy_file_range,
                    fi.as_raw_fd(),
                    &mut off_in as *mut libc::loff_t,
                    fo.as_raw_fd(),
                    &mut off_out as *mut libc::loff_t,
                    len as usize,
                    0u32,
                )
            };
            if r < 0 {
                return Err(io::Error::last_os_error());
            }
            return Ok(r as usize);
        }
        if !in_ovl && !out_ovl {
            return self.inner.copyfilerange(
                ctx, inode_in, handle_in, offset_in, inode_out, handle_out, offset_out, len, flags,
            );
        }
        Err(exdev())
    }

    fn setxattr(
        &self,
        ctx: Context,
        inode: u64,
        name: &Name<'_>,
        value: &[u8],
        flags: u32,
        extra_flags: SetxattrFlags,
    ) -> io::Result<()> {
        let _ = extra_flags;
        if Self::is_overlay_ino(inode) {
            let mut st = self
                .state
                .lock()
                .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
            let ov = st
                .overlay
                .as_mut()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))?;
            return ov.xattr_set(
                inode,
                name.as_c_str().to_bytes(),
                value,
                flags,
            );
        }
        self.inner
            .setxattr(ctx, inode, name, value, flags, extra_flags)
    }

    fn getxattr(
        &self,
        ctx: Context,
        inode: u64,
        name: &Name<'_>,
        size: u32,
    ) -> io::Result<GetxattrReply> {
        if Self::is_overlay_ino(inode) {
            let mut st = self
                .state
                .lock()
                .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
            let ov = st
                .overlay
                .as_mut()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))?;
            return ov.xattr_get(inode, name.as_c_str().to_bytes(), size);
        }
        self.inner.getxattr(ctx, inode, name, size)
    }

    fn listxattr(
        &self,
        ctx: Context,
        inode: u64,
        size: u32,
    ) -> io::Result<ListxattrReply> {
        if Self::is_overlay_ino(inode) {
            let mut st = self
                .state
                .lock()
                .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
            let ov = st
                .overlay
                .as_mut()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))?;
            return ov.xattr_list(inode, size);
        }
        self.inner.listxattr(ctx, inode, size)
    }

    fn removexattr(&self, ctx: Context, inode: u64, name: &Name<'_>) -> io::Result<()> {
        if Self::is_overlay_ino(inode) {
            let mut st = self
                .state
                .lock()
                .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
            let ov = st
                .overlay
                .as_mut()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))?;
            return ov.xattr_remove(inode, name.as_c_str().to_bytes());
        }
        self.inner.removexattr(ctx, inode, name)
    }

    fn opendir(
        &self,
        ctx: Context,
        inode: u64,
        flags: u32,
    ) -> io::Result<(Option<u64>, OpenOptions)> {
        if Self::is_overlay_ino(inode) {
            let mut st = self
                .state
                .lock()
                .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
            let ov = st
                .overlay
                .as_mut()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))?;
            let h = ov.opendir(inode)?;
            return Ok((Some(OVL_BIT | h), OpenOptions::empty()));
        }
        if !self
            .overlay_active
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return self.inner.opendir(ctx, inode, flags);
        }
        let mut st = self
            .state
            .lock()
            .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
        if let (Some(vr), Some(ov)) = (st.volume_root, st.overlay.as_mut()) {
            if inode == vr {
                let entries = ov.dir_entries_for_volume()?;
                let local = alloc_ovl_handle_local();
                ov.handles.insert(
                    local,
                    OHandle::Dir {
                        entries: Arc::new(entries),
                        inode,
                    },
                );
                return Ok((Some(OVL_BIT | local), OpenOptions::empty()));
            }
        }
        drop(st);
        self.inner.opendir(ctx, inode, flags)
    }

    fn readdir(
        &self,
        ctx: Context,
        inode: u64,
        handle: u64,
        size: u32,
        offset: u64,
    ) -> io::Result<Self::DirIter> {
        if Self::is_overlay_handle(handle) {
            let st = self
                .state
                .lock()
                .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
            let ov = st
                .overlay
                .as_ref()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))?;
            return Ok(SandswapDirIter::Overlay(
                ov.readdir(Self::inner_handle(handle), offset)?,
            ));
        }
        if self.overlay_active.load(Ordering::Acquire) {
            let vr = self.volume_root_ino.load(Ordering::Acquire);
            if vr != 0 && inode == vr {
                return Err(io::Error::from_raw_os_error(libc::EBADF));
            }
        }
        Ok(SandswapDirIter::Inner(
            self.inner.readdir(ctx, inode, handle, size, offset)?,
        ))
    }

    fn fsyncdir(
        &self,
        ctx: Context,
        inode: u64,
        datasync: bool,
        handle: u64,
    ) -> io::Result<()> {
        if Self::is_overlay_handle(handle) {
            let mut st = self
                .state
                .lock()
                .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
            let ov = st
                .overlay
                .as_mut()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))?;
            let h = Self::inner_handle(handle);
            let id = match ov.handles.get(&h) {
                Some(OHandle::Dir { inode: dir_inode, .. }) => {
                    if *dir_inode != inode {
                        return Err(io::Error::from_raw_os_error(libc::EBADF));
                    }
                    *dir_inode
                }
                Some(OHandle::File { .. }) => {
                    return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
                }
                None => return Err(io::Error::from_raw_os_error(libc::EBADF)),
            };
            if Self::is_overlay_ino(id) {
                return ov.fsyncdir(id, datasync);
            }
            // The volume-root view is synthetic: only the metadata log needs
            // a durability push.
            ov.sync_meta();
            return Ok(());
        }
        self.inner.fsyncdir(ctx, inode, datasync, handle)
    }

    fn releasedir(
        &self,
        ctx: Context,
        inode: u64,
        flags: u32,
        handle: u64,
    ) -> io::Result<()> {
        if Self::is_overlay_handle(handle) {
            if let Ok(mut st) = self.state.lock() {
                if let Some(ov) = st.overlay.as_mut() {
                    let h = Self::inner_handle(handle);
                    let matches = match ov.handles.get(&h) {
                        Some(OHandle::File { inode: h_inode, .. })
                        | Some(OHandle::Dir { inode: h_inode, .. }) => *h_inode == inode,
                        None => true,
                    };
                    if !matches {
                        return Err(io::Error::from_raw_os_error(libc::EBADF));
                    }
                    ov.handles.remove(&h);
                }
            }
            return Ok(());
        }
        self.inner.releasedir(ctx, inode, flags, handle)
    }
}


impl crate::filesystem::SerializableFileSystem for SandswapFs {}

#[cfg(test)]
#[path = "sandswapfs_tests.rs"]
mod tests;
