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
//! `Overlay` merges the host read-only OverlayFS lower at `<volume>/rootfs`
//! with the per-SandFS writable upper at `<volume>/rootfs-upper`;
//! `SandswapFs` routes the virtual `rootfs` subtree to it and everything else
//! to `PassthroughFs`.
//!
//! Security notes:
//! * Host paths resolve through `oslib::do_open_relative_to`
//!   (`openat2(RESOLVE_IN_ROOT)`) from pinned root fds; `..` and absolute
//!   symlinks cannot escape lower/upper.
//! * Names are validated `Name` components; internal names are hidden.
//! * Upper metadata is untrusted input; header/record CRC and format errors
//!   fail closed. Activation is lazy: it validates only the small header and
//!   maps the file; per-path records are validated as they are decoded.
//! * Ownership/mode/xattrs are virtual (0:0 default); host files stay owned
//!   by the FUSE daemon and never receive guest SUID/SGID bits.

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
/// kept): a double-buffered header, a mirrored open-addressed hash table of
/// record offsets, and append-only CRC-framed records. Cold activation reads
/// only the small header and maps the file; individual records are decoded on
/// demand, so a multi-megabyte metadata table adds no cold-start parse cost.
const META_MAGIC: &[u8; 8] = b"SSWMETA1";
/// Explicit metadata format version stored in every header copy. Bump only
/// for an incompatible on-disk layout so future readers can distinguish this
/// layout and choose migration or fail-closed handling.
const META_FORMAT_VERSION: u32 = 2;
const META_HDR_COPY_LEN: usize = 64;
const META_HDR_A_OFF: u64 = 0;
const META_HDR_B_OFF: u64 = 4096;
const META_HDR_FLAG_REDIRECTS: u32 = 1;
const META_TABLE_A_OFF: u64 = 8192;
const STAMP_NAME: &[u8] = b".sandswap-template";
const OPAQUE_NAME: &[u8] = b".sandswap-opaque";
const WH_PREFIX: &[u8] = b".wh.";
const TMP_PREFIX: &[u8] = b".sandswap-tmp-";
/// Hard bound on the live override table (paths). Beyond it the overlay stops
/// persisting new metadata (xattr sets fail ENOSPC, mode/owner records are
/// skipped) so a hostile create/chmod storm cannot grow the daemon heap
/// without bound. The tenant's storage quota remains the primary limit.
const MAX_META_ENTRIES: usize = 524_288;
const MAX_XATTR_NAME: usize = 255;
const MAX_XATTR_VALUE: usize = 64 << 10;
/// Aggregate cap over virtual xattrs and masked-lower-xattr names, including
/// their encoded name/value bytes and length prefixes.
const MAX_XATTR_BYTES: usize = 4 << 20;
const MAX_PATH_LEN: usize = 4096;
/// Upper bound for one metadata record: header plus the longest path plus a
/// complete override body (all virtual xattrs included).
const MAX_META_RECORD_BYTES: usize =
    META_REC_HEADER_LEN + MAX_PATH_LEN + 1 + MAX_XATTR_BYTES + 16 * 1024;
const META_TABLE_SLOTS: usize = MAX_META_ENTRIES * 2;
const META_TABLE_BYTES: usize = META_TABLE_SLOTS * 4;
const META_TABLE_B_OFF: u64 = META_TABLE_A_OFF + META_TABLE_BYTES as u64;
const META_DATA_START: u64 = META_TABLE_B_OFF + META_TABLE_BYTES as u64;
/// Cap on one compacted live metadata image.
const MAX_SNAPSHOT_BYTES: u64 = 64 << 20;
/// Compact once append churn since the last compaction reaches this size.
const MAX_META_CHURN_BYTES: u64 = 2 << 20;
/// Bounded cap for the whole metadata file.
const MAX_META_FILE_BYTES: u64 = META_DATA_START
    + MAX_SNAPSHOT_BYTES
    + MAX_META_CHURN_BYTES
    + MAX_META_RECORD_BYTES as u64;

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
    // Host-side shared-group access for template/provision identities; never
    // give regular files SUID/SGID, and keep setgid on directories. The guest
    // still sees `requested` through the virtual mode override.
    let base = requested & 0o1777 & !0o002;
    if is_dir {
        base | 0o770 | 0o2000
    } else {
        base | 0o660
    }
}

/// Kernel-internal `FMODE_EXEC` bit carried by execve() opens; `openat2`
/// rejects it with `EINVAL`, unlike legacy `openat`, so strip it before
/// pinning resolution.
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
    meta: MetaStore,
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

    /// Deny mutations of volume-root control names while the overlay backend
    /// is active, so a chroot escape cannot corrupt state the next activation
    /// parses.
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
        // The volume path is pinned by the filter before this runs. Do NOT
        // canonicalize: this executes on the seccomp-restricted virtio-fs
        // thread, whose allow-list omits the path-resolution syscalls.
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

        let meta = MetaStore::open(&upper)?;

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
            meta,
        };
        // Activation is read-only for metadata: only the small header is
        // validated and the file is mapped; records are decoded lazily on
        // first access. An empty file initializes on the first write. If
        // future metadata changes lengthen cold-path loading, defer that
        // work to first-access lazy loading instead of parsing it up front.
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
        self.present(&mut attr, b"")?;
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

    fn present(&self, st: &mut libc::stat64, rel: &[u8]) -> io::Result<()> {
        st.st_uid = 0;
        st.st_gid = 0;
        st.st_dev = VIRTUAL_DEV;
        // Deterministic path-based inode: stable across copy-up and equal
        // between lookup and readdir. Hardlink identity is a documented v1
        // limitation (see the SEP).
        st.st_ino = ino_for_path(rel);
        if let Some(ov) = self.meta.get_meta(rel)? {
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
        Ok(())
    }

    /// Presentation for an inode, including a deleted (open-but-unlinked)
    /// inode's frozen snapshot. The snapshot keeps the old owner/mode/st_ino
    /// visible on the surviving file descriptor after a same-name recreate.
    fn present_inode(&self, st: &mut libc::stat64, ino: &OInode) -> io::Result<()> {
        st.st_uid = 0;
        st.st_gid = 0;
        st.st_dev = VIRTUAL_DEV;
        st.st_ino = match &ino.saved {
            Some((_, saved_ino)) => *saved_ino,
            None => ino_for_path(&ino.rel),
        };
        if ino.deleted {
            if let Some((ov, _)) = ino.saved.as_ref() {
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
        } else if let Some(ov) = self.meta.get_meta(&ino.rel)? {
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
        Ok(())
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
    fn lower_path(&self, rel: &[u8]) -> io::Result<Vec<u8>> {
        if rel.is_empty() {
            return Ok(Vec::new());
        }
        if !self.meta.has_redirects() {
            return Ok(rel.to_vec());
        }
        let mut end = rel.len();
        loop {
            if let Some(redir) = self.meta.get_redirect(&rel[..end])? {
                if end == rel.len() {
                    return Ok(redir);
                }
                let mut out = redir;
                out.extend_from_slice(&rel[end..]);
                return Ok(out);
            }
            let Some(i) = rel[..end].iter().rposition(|&b| b == b'/') else {
                break;
            };
            if i == 0 {
                break;
            }
            end = i;
        }
        Ok(rel.to_vec())
    }

    /// Persist an origin redirect for a renamed lower-backed directory.
    fn record_redirect(&mut self, rel: &[u8], lower: &[u8]) -> io::Result<()> {
        if !valid_redirect_target(lower) {
            return Err(einval());
        }
        if !self.meta.ensure_entry_room(rel)? {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        let lower = lower.to_vec();
        self.meta
            .update_meta_fields(rel, |fields| fields.redirect = Some(lower))
    }

    /// Carry a path's metadata overrides (including virtual xattrs) to a new
    /// hard link name.
    fn copy_override(&mut self, src: &[u8], dst: &[u8]) -> io::Result<()> {
        let Some(ov) = self.meta.get_override(src)? else {
            return Ok(());
        };
        if !self.meta.ensure_entry_room(dst)? {
            return Ok(());
        }
        match self.meta.put_override(dst, &ov) {
            Ok(()) => Ok(()),
            Err(e) if e.raw_os_error() == Some(libc::ENOSPC) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Record a mode/owner override. The operation that requested it has
    /// already succeeded; if the table is full the record is skipped and the
    /// presentation falls back to the host stat (bounded-memory policy).
    fn record_override(&mut self, rel: &[u8], f: impl FnOnce(&mut MetaFields)) -> io::Result<()> {
        if !self.meta.ensure_entry_room(rel)? {
            debug!("overlay: override table full; skipping metadata record");
            return Ok(());
        }
        self.meta.update_meta_fields(rel, f)
    }

    /// Store a virtual xattr. Values never reach the host filesystem, so the
    /// daemon needs no capability, the host volume never carries guest
    /// capabilities, and a shared backend without xattr support still works.
    fn record_xattr_set(&mut self, rel: &[u8], name: &[u8], value: &[u8]) -> io::Result<()> {
        if !valid_meta_xattr_name(name) || value.len() > MAX_XATTR_VALUE {
            return Err(io::Error::from_raw_os_error(libc::E2BIG));
        }
        if !self.meta.ensure_entry_room(rel)? {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        self.meta
            .update_xattr(rel, XattrOp::Set(name.to_vec(), value.to_vec()))
    }

    /// Mask a lower xattr (the guest's removexattr), or drop a virtual one.
    fn record_xattr_removed(&mut self, rel: &[u8], name: &[u8]) -> io::Result<()> {
        if !valid_meta_xattr_name(name) {
            return Err(io::Error::from_raw_os_error(libc::E2BIG));
        }
        if !self.meta.ensure_entry_room(rel)? {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        self.meta
            .update_xattr(rel, XattrOp::Mask(name.to_vec()))
    }

    /// Drop every override for a path and its descendants (unlink/rmdir and
    /// rename-over-a-target). A tombstone record makes the deletion survive a
    /// reload; recreating the path then starts from clean metadata.
    fn remove_overrides(&mut self, rel: &[u8]) -> io::Result<()> {
        self.meta.remove_tree(rel)
    }

    fn remove_override_exact(&mut self, rel: &[u8]) -> io::Result<()> {
        self.meta.remove_exact(rel)
    }

    /// Rewrite the live table as a compact binary image (tmp file + rename),
    /// fsync it, and reopen it.
    fn compact_meta(&mut self) -> io::Result<()> {
        self.meta.compact()
    }

    fn sync_meta(&mut self) {
        self.meta.sync_meta();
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

    fn lower_xattr_exists(&self, rel: &[u8], name: &[u8]) -> io::Result<bool> {
        let lower_rel = self.lower_path(rel)?;
        Ok(match open_in_root(&self.lower, &lower_rel, libc::O_RDONLY | libc::O_NONBLOCK, None) {
            Ok(f) => xattr_len(f.as_raw_fd(), name).is_some(),
            Err(_) => false,
        })
    }

    fn xattr_get(&mut self, inode: u64, name: &[u8], size: u32) -> io::Result<GetxattrReply> {
        let ino = self.inode(inode)?.clone();
        if ino.deleted {
            return Err(enodata());
        }
        if ino.kind == libc::S_IFLNK {
            return Err(eopnotsupp());
        }
        if let Some(ov) = self.meta.get_override(&ino.rel)? {
            if let Some(v) = ov.xattrs.get(name) {
                return reply_xattr(v, size);
            }
            if ov.xattr_removed.contains(name) {
                return Err(enodata());
            }
        }
        if ino.in_lower {
            let lower_rel = self.lower_path(&ino.rel)?;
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
            let lower_rel = self.lower_path(&ino.rel)?;
            if let Ok(f) =
                open_in_root(&self.lower, &lower_rel, libc::O_RDONLY | libc::O_NONBLOCK, None)
            {
                if let Ok(list) = fd_list_xattrs(f.as_raw_fd()) {
                    names.extend(list);
                }
            }
        }
        if let Some(ov) = self.meta.get_override(&ino.rel)? {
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
        let state = self.meta.xattr_state(&ino.rel, name)?;
        let masked = matches!(state, XattrState::Masked);
        let virt = matches!(state, XattrState::Present(_));
        let exists = virt
            || (!masked && ino.in_lower && self.lower_xattr_exists(&ino.rel, name)?);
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
        let state = self.meta.xattr_state(&ino.rel, name)?;
        let masked = matches!(state, XattrState::Masked);
        let virt = matches!(state, XattrState::Present(_));
        let lower = !masked && ino.in_lower && self.lower_xattr_exists(&ino.rel, name)?;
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
    fn exists_merged(&self, parent_rel: &[u8], name: &[u8]) -> io::Result<bool> {
        let rel = join_rel(parent_rel, name);
        if stat_at(&self.upper, &rel).is_ok() {
            return Ok(true);
        }
        if self.is_opaque(parent_rel) || self.has_whiteout(parent_rel, name) {
            return Ok(false);
        }
        let lower_rel = self.lower_path(&rel)?;
        Ok(stat_at(&self.lower, &lower_rel).is_ok())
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
        let lower_rel = self.lower_path(&rel)?;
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
        self.present(&mut attr, &rel)?;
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
            let lower_rel = self.lower_path(&ino.rel)?;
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
                    self.present_inode(&mut st, &ino)?;
                    return Ok((st, ATTR_TIMEOUT));
                }
            }
            return Err(enoent());
        }
        let mut st = self.current_stat(&ino)?;
        self.present_inode(&mut st, &ino)?;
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
        let lower_rel = self.lower_path(&ino.rel)?;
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
                    .meta
                    .get_meta(&ino.rel)?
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
        let lower_rel = self.lower_path(rel)?;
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
            .meta
            .get_meta(rel)?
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
        let lower_rel = self.lower_path(rel)?;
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
                    .meta
                    .get_meta(rel)?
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
            let mode = self
                .meta
                .get_meta(&rel)?
                .and_then(|ov| ov.mode)
                .unwrap_or_else(|| {
                    self.current_stat(&ino)
                        .map(|st| (st.st_mode as u32) & 0o7777)
                        .unwrap_or(0)
                })
                & !0o6000;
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
        let path = if ino.in_upper {
            ino.rel.clone()
        } else {
            self.lower_path(&ino.rel)?
        };
        let root = if ino.in_upper { &self.upper } else { &self.lower };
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
        let lower_rel = self.lower_path(&rel)?;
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
        if self.exists_merged(&parent_rel, name)? {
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
        if self.exists_merged(&parent_rel, name)? {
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
        if self.exists_merged(&parent_rel, name)? {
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
        let lower_rel = self.lower_path(&rel)?;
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
        let saved = self.meta.get_override(&rel)?;
        if let Some(id) = self.by_path.get(&rel).copied() {
            if let Some(ino) = self.inodes.get_mut(&id) {
                ino.deleted = true;
                ino.in_upper = false;
                ino.in_lower = false;
                ino.saved = saved.map(|o| (o, ino_for_path(&rel) ^ 0x9e37_79b9_7f4a_7c15 ^ id));
            }
        }
        self.remove_override_exact(&rel)?;
        Ok(())
    }

    fn merged_dir_has_visible_entries(&self, rel: &[u8]) -> io::Result<bool> {
        if let Some(entries) = open_dir_stream(&self.upper, rel)? {
            if entries.iter().any(|(name, _)| !is_internal_name(name)) {
                return Ok(true);
            }
        }
        if !self.is_opaque(rel) {
            let lower_rel = self.lower_path(rel)?;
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
        let lower_rel = self.lower_path(&rel)?;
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
        let saved = self.meta.get_override(&rel)?;
        if let Some(id) = self.by_path.get(&rel).copied() {
            if let Some(ino) = self.inodes.get_mut(&id) {
                ino.deleted = true;
                ino.in_upper = false;
                ino.in_lower = false;
                ino.saved = saved.map(|o| (o, ino_for_path(&rel) ^ 0x9e37_79b9_7f4a_7c15 ^ id));
            }
        }
        self.remove_overrides(&rel)?;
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
        if new_rel.len() > old_rel.len()
            && new_rel.starts_with(old_rel.as_slice())
            && new_rel[old_rel.len()] == b'/'
        {
            return Err(einval());
        }
        let old_lower = self.lower_path(&old_rel)?;
        let old_up = stat_at(&self.upper, &old_rel).ok();
        let old_low = stat_at(&self.lower, &old_lower).ok();
        if old_up.is_none() && old_low.is_none() {
            return Err(enoent());
        }
        if flags & libc::RENAME_NOREPLACE != 0 && self.lookup(newdir, newname).is_ok() {
            return Err(io::Error::from_raw_os_error(libc::EEXIST));
        }
        let dest_existed = self.exists_merged(&new_parent, newname)?;
        let new_lower = self.lower_path(&new_rel)?;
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
                    self.remove_overrides(&new_rel)?;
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
                self.move_inode_path(&old_rel, &new_rel, true)?;
                let has_mode_override = self
                    .meta
                    .get_meta(&new_rel)?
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
                self.remove_overrides(&new_rel)?;
            }
            if old_low.is_some() {
                self.create_whiteout(&old_parent, oldname)?;
            }
            self.move_inode_path(&old_rel, &new_rel, true)?;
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
            self.remove_override_exact(&new_rel)?;
        }
        if old_low.is_some() {
            self.create_whiteout(&old_parent, oldname)?;
        }
        self.move_inode_path(&old_rel, &new_rel, false)?;
        Ok(())
    }

    fn move_inode_path(&mut self, old_rel: &[u8], new_rel: &[u8], is_dir: bool) -> io::Result<()> {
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
        if is_dir {
            let moved = self.meta.visible_entries_with_prefix(old_rel)?;
            let mut planned: Vec<(Vec<u8>, Vec<u8>, Override)> =
                Vec::with_capacity(moved.len());
            for (old, ov) in moved {
                let mut new = new_rel.to_vec();
                new.extend_from_slice(&old[old_rel.len()..]);
                planned.push((old, new, ov));
            }
            for (old, new, ov) in &planned {
                self.meta.remove_exact(old)?;
                if !self.meta.ensure_entry_room(new)? {
                    return Err(io::Error::from_raw_os_error(libc::ENOSPC));
                }
                self.meta.put_override(new, ov)?;
            }
        } else if let Some(ov) = self.meta.get_override(old_rel)? {
            self.meta.remove_exact(old_rel)?;
            if !self.meta.ensure_entry_room(new_rel)? {
                return Err(io::Error::from_raw_os_error(libc::ENOSPC));
            }
            self.meta.put_override(new_rel, &ov)?;
        }
        Ok(())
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
        if self.exists_merged(&new_parent, newname)? {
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
        let lower_rel = self.lower_path(&ino.rel)?;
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
            let lower_dir = self.lower_path(&ino.rel)?;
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
                let lower_cur = ov.lower_path(&cur)?;
                if let Ok(st) = stat_at(&ov.lower, &lower_cur) {
                    if st.st_mode & libc::S_IFMT == libc::S_IFDIR {
                        let shown = st.st_mode as u32 & 0o7777;
                        let want = host_mode(shown, true);
                        let _ = chmod_at(&ov.upper, &cur, want);
                        let has_mode_override = ov
                            .meta
                            .get_meta(&cur)?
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
const META_FLAG_ALL: u8 = META_FLAG_UID
    | META_FLAG_GID
    | META_FLAG_MODE
    | META_FLAG_REDIRECT
    | META_FLAG_XATTRS
    | META_FLAG_XATTR_REMOVED;
const META_FLAG_META_MASK: u8 = META_FLAG_UID
    | META_FLAG_GID
    | META_FLAG_MODE
    | META_FLAG_REDIRECT;

const META_REC_MAGIC: &[u8; 4] = b"SSMR";
const META_REC_HEADER_LEN: usize = 32;
/// Decoded xattr blob bytes include two u32 list prefixes.
const MAX_XATTR_BLOB_BYTES: usize = MAX_XATTR_BYTES + 16;
const XATTR_BLOB_FULL: u8 = 0;
const XATTR_BLOB_PATCH: u8 = 1;
const XATTR_OP_SET: u8 = 1;
const XATTR_OP_MASK: u8 = 2;
const XATTR_OP_FORGET: u8 = 3;
const MAX_XATTR_PATCH_DEPTH: u8 = 64;
const META_REC_LIVE: u8 = 1;
const META_REC_TOMB: u8 = 2;
const META_REC_DEL: u8 = 3;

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

// Each successive table advances the previous remainder by one zero byte.
// Slicing by eight keeps the IEEE CRC result while avoiding a byte-at-a-time
// dependency chain over large xattr blobs.
const fn crc32_slices() -> [[u32; 256]; 8] {
    let mut tables = [[0u32; 256]; 8];
    tables[0] = make_crc32_table();
    let mut i = 1;
    while i < 8 {
        let mut b = 0;
        while b < 256 {
            let r = tables[i - 1][b];
            tables[i][b] = tables[0][r as u8 as usize] ^ (r >> 8);
            b += 1;
        }
        i += 1;
    }
    tables
}

static CRC32_TABLES: [[u32; 256]; 8] = crc32_slices();

fn crc32_update(mut crc: u32, mut data: &[u8]) -> u32 {
    let t = &CRC32_TABLES;
    while data.len() >= 8 {
        let lo = crc ^ u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        crc = t[7][lo as u8 as usize]
            ^ t[6][(lo >> 8) as u8 as usize]
            ^ t[5][(lo >> 16) as u8 as usize]
            ^ t[4][(lo >> 24) as usize]
            ^ t[3][data[4] as usize]
            ^ t[2][data[5] as usize]
            ^ t[1][data[6] as usize]
            ^ t[0][data[7] as usize];
        data = &data[8..];
    }
    for &b in data {
        crc = t[0][(crc as u8 ^ b) as usize] ^ (crc >> 8);
    }
    crc
}

fn crc32_ieee(data: &[u8]) -> u32 {
    !crc32_update(0xFFFF_FFFF, data)
}

fn crc32_parts(parts: &[&[u8]]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for part in parts {
        crc = crc32_update(crc, part);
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

fn xattr_parts_bytes(
    xattrs: &HashMap<Vec<u8>, Vec<u8>>,
    removed: &HashSet<Vec<u8>>,
) -> usize {
    let mut total = 0usize;
    for (name, value) in xattrs {
        total = total.saturating_add(xattr_entry_bytes(name, value));
    }
    for name in removed {
        total = total.saturating_add(name.len().saturating_add(4));
    }
    total
}

fn override_xattr_bytes(ov: &Override) -> usize {
    xattr_parts_bytes(&ov.xattrs, &ov.xattr_removed)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum XattrState {
    Absent,
    Masked,
    Present(usize),
}

enum XattrOp {
    Set(Vec<u8>, Vec<u8>),
    Mask(Vec<u8>),
    Forget(Vec<u8>),
}

impl XattrOp {
    fn name(&self) -> &[u8] {
        match self {
            XattrOp::Set(name, _) | XattrOp::Mask(name) | XattrOp::Forget(name) => name,
        }
    }

    fn apply(&self, xattrs: &mut HashMap<Vec<u8>, Vec<u8>>, removed: &mut HashSet<Vec<u8>>) {
        match self {
            XattrOp::Set(name, value) => {
                removed.remove(name);
                xattrs.insert(name.clone(), value.clone());
            }
            XattrOp::Mask(name) => {
                xattrs.remove(name);
                removed.insert(name.clone());
            }
            XattrOp::Forget(name) => {
                xattrs.remove(name);
                removed.remove(name);
            }
        }
    }

    fn new_entry_bytes(&self) -> usize {
        match self {
            XattrOp::Set(name, value) => xattr_entry_bytes(name, value),
            XattrOp::Mask(name) => name.len().saturating_add(4),
            XattrOp::Forget(_) => 0,
        }
    }
}

fn old_entry_bytes(state: XattrState, name: &[u8]) -> usize {
    match state {
        XattrState::Present(bytes) => bytes,
        XattrState::Masked => name.len().saturating_add(4),
        XattrState::Absent => 0,
    }
}

fn encode_meta_values(
    out: &mut Vec<u8>,
    uid: Option<u32>,
    gid: Option<u32>,
    mode: Option<u32>,
    redirect: Option<&[u8]>,
) {
    let mut flags = 0u8;
    if uid.is_some() {
        flags |= META_FLAG_UID;
    }
    if gid.is_some() {
        flags |= META_FLAG_GID;
    }
    if mode.is_some() {
        flags |= META_FLAG_MODE;
    }
    if redirect.is_some() {
        flags |= META_FLAG_REDIRECT;
    }
    out.push(flags);
    if let Some(uid) = uid {
        put_u32(out, uid);
    }
    if let Some(gid) = gid {
        put_u32(out, gid);
    }
    if let Some(mode) = mode {
        put_u32(out, mode);
    }
    if let Some(lower) = redirect {
        put_bytes(out, lower);
    }
}

fn encode_meta_fields(out: &mut Vec<u8>, fields: &MetaFields) {
    encode_meta_values(
        out,
        fields.uid,
        fields.gid,
        fields.mode,
        fields.redirect.as_deref(),
    );
}

fn encode_override_meta(out: &mut Vec<u8>, ov: &Override) {
    encode_meta_values(
        out,
        ov.uid,
        ov.gid,
        ov.mode,
        ov.redirect.as_deref(),
    );
}

fn decode_override_meta(buf: &[u8]) -> io::Result<MetaFields> {
    let mut off = 0usize;
    let flags = read_u8(buf, &mut off)?;
    if flags & !META_FLAG_META_MASK != 0 {
        return Err(invalid_meta("invalid metadata flags"));
    }
    let uid = if flags & META_FLAG_UID != 0 {
        Some(read_u32_le(buf, &mut off)?)
    } else {
        None
    };
    let gid = if flags & META_FLAG_GID != 0 {
        Some(read_u32_le(buf, &mut off)?)
    } else {
        None
    };
    let mode = if flags & META_FLAG_MODE != 0 {
        Some(read_u32_le(buf, &mut off)?)
    } else {
        None
    };
    let redirect = if flags & META_FLAG_REDIRECT != 0 {
        let lower = read_bytes(buf, &mut off, MAX_PATH_LEN)?;
        if !valid_redirect_target(lower) {
            return Err(invalid_meta("invalid redirect target"));
        }
        Some(lower.to_vec())
    } else {
        None
    };
    if off != buf.len() {
        return Err(invalid_meta("trailing bytes in metadata fields"));
    }
    Ok(MetaFields {
        uid,
        gid,
        mode,
        redirect,
    })
}

fn encode_xattr_blob(ov: &Override) -> (Vec<u8>, usize) {
    let xb = override_xattr_bytes(ov);
    if ov.xattrs.is_empty() && ov.xattr_removed.is_empty() {
        return (Vec::new(), 0);
    }
    let mut out = Vec::with_capacity(xb + 9);
    out.push(XATTR_BLOB_FULL);
    let mut xattrs: Vec<(&Vec<u8>, &Vec<u8>)> = ov.xattrs.iter().collect();
    xattrs.sort_by(|a, b| a.0.cmp(b.0));
    put_u32(&mut out, xattrs.len() as u32);
    for (name, value) in xattrs {
        put_bytes(&mut out, name);
        put_bytes(&mut out, value);
    }
    let mut removed: Vec<&Vec<u8>> = ov.xattr_removed.iter().collect();
    removed.sort();
    put_u32(&mut out, removed.len() as u32);
    for name in removed {
        put_bytes(&mut out, name);
    }
    (out, xb)
}

fn decode_xattr_payload(
    buf: &[u8],
) -> io::Result<(HashMap<Vec<u8>, Vec<u8>>, HashSet<Vec<u8>>, usize)> {
    let mut xattrs = HashMap::new();
    let mut removed = HashSet::new();
    let mut off = 0usize;
    let mut xattr_total = 0usize;
    let count = read_u32_le(buf, &mut off)? as usize;
    if count > buf.len().saturating_sub(off) / 9 {
        return Err(invalid_meta("invalid xattr count"));
    }
    for _ in 0..count {
        let name = read_bytes(buf, &mut off, MAX_XATTR_NAME)?;
        if !valid_meta_xattr_name(name) {
            return Err(invalid_meta("invalid xattr name"));
        }
        let value = read_bytes(buf, &mut off, MAX_XATTR_VALUE)?;
        if xattrs.insert(name.to_vec(), value.to_vec()).is_some() {
            return Err(invalid_meta("duplicate xattr"));
        }
        xattr_total = xattr_total.saturating_add(xattr_entry_bytes(name, value));
        if xattr_total > MAX_XATTR_BYTES {
            return Err(invalid_meta("metadata xattr cap exceeded"));
        }
    }
    let removed_count = read_u32_le(buf, &mut off)? as usize;
    if removed_count > buf.len().saturating_sub(off) / 5 {
        return Err(invalid_meta("invalid removed-xattr count"));
    }
    for _ in 0..removed_count {
        let name = read_bytes(buf, &mut off, MAX_XATTR_NAME)?;
        if !valid_meta_xattr_name(name) {
            return Err(invalid_meta("invalid xattr name"));
        }
        if !removed.insert(name.to_vec()) {
            return Err(invalid_meta("duplicate removed xattr"));
        }
        xattr_total = xattr_total.saturating_add(name.len().saturating_add(4));
        if xattr_total > MAX_XATTR_BYTES {
            return Err(invalid_meta("metadata xattr cap exceeded"));
        }
    }
    if off != buf.len() {
        return Err(invalid_meta("trailing bytes in metadata xattr blob"));
    }
    if xattr_total == 0 {
        return Err(invalid_meta("empty metadata xattr blob"));
    }
    if xattrs.keys().any(|name| removed.contains(name)) {
        return Err(invalid_meta("xattr is both set and removed"));
    }
    Ok((xattrs, removed, xattr_total))
}

fn decode_override_body(meta: &[u8], blob: &[u8]) -> io::Result<(Override, usize)> {
    let fields = decode_override_meta(meta)?;
    if blob.is_empty() {
        return Ok((
            Override {
                uid: fields.uid,
                gid: fields.gid,
                mode: fields.mode,
                redirect: fields.redirect,
                xattrs: HashMap::new(),
                xattr_removed: HashSet::new(),
            },
            0,
        ));
    }
    if blob[0] != XATTR_BLOB_FULL {
        return Err(invalid_meta("expected full metadata xattr blob"));
    }
    let (xattrs, xattr_removed, xattr_total) = decode_xattr_payload(&blob[1..])?;
    Ok((
        Override {
            uid: fields.uid,
            gid: fields.gid,
            mode: fields.mode,
            redirect: fields.redirect,
            xattrs,
            xattr_removed,
        },
        xattr_total,
    ))
}

fn encode_meta_header(h: &MetaHeader) -> [u8; META_HDR_COPY_LEN] {
    let mut header = [0u8; META_HDR_COPY_LEN];
    header[..8].copy_from_slice(&META_MAGIC[..]);
    header[8..16].copy_from_slice(&h.seed.to_le_bytes());
    header[16..24].copy_from_slice(&h.gen.to_le_bytes());
    header[24..28].copy_from_slice(&h.live_records.to_le_bytes());
    header[28..32].copy_from_slice(&h.tombstones.to_le_bytes());
    header[32..40].copy_from_slice(&h.xattr_bytes.to_le_bytes());
    header[40..48].copy_from_slice(&h.compacted_len.to_le_bytes());
    header[48..52].copy_from_slice(&h.flags.to_le_bytes());
    header[52..56].copy_from_slice(&h.used_slots.to_le_bytes());
    header[56..60].copy_from_slice(&h.format_version.to_le_bytes());
    let crc = crc32_ieee(&header[..60]);
    header[60..64].copy_from_slice(&crc.to_le_bytes());
    header
}

fn decode_meta_header(buf: &[u8], file_len: u64) -> io::Result<MetaHeader> {
    if buf.len() < META_HDR_COPY_LEN {
        return Err(invalid_meta("truncated metadata header"));
    }
    if &buf[..8] != &META_MAGIC[..] {
        return Err(invalid_meta("unrecognized .sandswap-meta format"));
    }
    let crc = u32::from_le_bytes([buf[60], buf[61], buf[62], buf[63]]);
    if crc32_ieee(&buf[..60]) != crc {
        return Err(invalid_meta("metadata header CRC mismatch"));
    }
    let seed = u64::from_le_bytes([buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15]]);
    let gen = u64::from_le_bytes([buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23]]);
    let live_records = u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]);
    let tombstones = u32::from_le_bytes([buf[28], buf[29], buf[30], buf[31]]);
    let xattr_bytes = u64::from_le_bytes([buf[32], buf[33], buf[34], buf[35], buf[36], buf[37], buf[38], buf[39]]);
    let compacted_len = u64::from_le_bytes([buf[40], buf[41], buf[42], buf[43], buf[44], buf[45], buf[46], buf[47]]);
    let flags = u32::from_le_bytes([buf[48], buf[49], buf[50], buf[51]]);
    let used_slots = u32::from_le_bytes([buf[52], buf[53], buf[54], buf[55]]);
    let format_version = u32::from_le_bytes([buf[56], buf[57], buf[58], buf[59]]);
    if format_version != META_FORMAT_VERSION {
        return Err(invalid_meta("unsupported metadata format version"));
    }
    if flags & !META_HDR_FLAG_REDIRECTS != 0 {
        return Err(invalid_meta("invalid metadata header flags"));
    }
    if used_slots as usize > META_TABLE_SLOTS
        || (live_records as u64).saturating_add(tombstones as u64) > used_slots as u64
    {
        return Err(invalid_meta("metadata slot accounting is out of range"));
    }
    if compacted_len < META_DATA_START || compacted_len > file_len {
        return Err(invalid_meta("metadata compacted length is out of range"));
    }
    if live_records as usize > MAX_META_ENTRIES {
        return Err(invalid_meta("metadata live record count exceeds the cap"));
    }
    if tombstones as usize > META_TABLE_SLOTS {
        return Err(invalid_meta("metadata tombstone count exceeds the table"));
    }
    if xattr_bytes > MAX_XATTR_BYTES as u64 {
        return Err(invalid_meta("metadata xattr accounting exceeds the cap"));
    }
    Ok(MetaHeader {
        seed,
        gen,
        live_records,
        tombstones,
        xattr_bytes,
        compacted_len,
        flags,
        used_slots,
        format_version,
    })
}

fn encode_meta_record_at(
    key: &[u8],
    kind: u8,
    meta: &[u8],
    xattr_off: u32,
    xattr_len: u32,
    xattr_crc: u32,
    xattr_bytes: u32,
) -> io::Result<Vec<u8>> {
    if key.len() > u16::MAX as usize || meta.len() > u32::MAX as usize {
        return Err(invalid_meta("metadata record field too large"));
    }
    let total = META_REC_HEADER_LEN
        .checked_add(key.len())
        .and_then(|v| v.checked_add(meta.len()))
        .ok_or_else(|| invalid_meta("metadata record length overflow"))?;
    if total > MAX_META_RECORD_BYTES
        || xattr_len as usize > MAX_XATTR_BLOB_BYTES
        || xattr_bytes as usize > MAX_XATTR_BYTES
        || total.saturating_add(xattr_len as usize) > MAX_META_RECORD_BYTES
    {
        return Err(io::Error::from_raw_os_error(libc::ENOSPC));
    }
    if xattr_len == 0 && (xattr_off != 0 || xattr_crc != 0 || xattr_bytes != 0) {
        return Err(invalid_meta("metadata xattr reference without length"));
    }
    let mut head = [0u8; META_REC_HEADER_LEN];
    head[..4].copy_from_slice(&META_REC_MAGIC[..]);
    head[4] = kind;
    head[5] = 0;
    head[6..8].copy_from_slice(&(key.len() as u16).to_le_bytes());
    head[8..12].copy_from_slice(&(meta.len() as u32).to_le_bytes());
    head[12..16].copy_from_slice(&xattr_off.to_le_bytes());
    head[16..20].copy_from_slice(&xattr_len.to_le_bytes());
    head[20..24].copy_from_slice(&xattr_crc.to_le_bytes());
    head[24..28].copy_from_slice(&xattr_bytes.to_le_bytes());
    let crc = crc32_parts(&[&head[..28], key, meta]);
    head[28..32].copy_from_slice(&crc.to_le_bytes());
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&head);
    out.extend_from_slice(key);
    out.extend_from_slice(meta);
    Ok(out)
}

fn encode_meta_record(
    key: &[u8],
    kind: u8,
    meta: &[u8],
    xattr_bytes: u32,
) -> io::Result<Vec<u8>> {
    encode_meta_record_at(key, kind, meta, 0, 0, 0, xattr_bytes)
}

fn encode_live_record_at(
    key: &[u8],
    meta: &[u8],
    xattr_off: u32,
    xattr_len: u32,
    xattr_crc: u32,
    xattr_bytes: u32,
) -> io::Result<Vec<u8>> {
    encode_meta_record_at(
        key,
        META_REC_LIVE,
        meta,
        xattr_off,
        xattr_len,
        xattr_crc,
        xattr_bytes,
    )
}

fn encode_live_frame(
    key: &[u8],
    meta: &[u8],
    blob: &[u8],
    xattr_bytes: u32,
    start_off: u64,
) -> io::Result<Vec<u8>> {
    let record_len = META_REC_HEADER_LEN + key.len() + meta.len();
    let (xattr_off, xattr_len, xattr_crc) = if blob.is_empty() {
        (0, 0, 0)
    } else {
        let off64 = start_off
            .checked_add(record_len as u64)
            .ok_or_else(|| invalid_meta("metadata xattr offset overflow"))?;
        if off64 > u32::MAX as u64 {
            return Err(invalid_meta("metadata xattr offset overflow"));
        }
        let off = off64 as u32;
        (off, blob.len() as u32, crc32_ieee(blob))
    };
    let rec = encode_live_record_at(
        key,
        meta,
        xattr_off,
        xattr_len,
        xattr_crc,
        xattr_bytes,
    )?;
    if blob.is_empty() {
        return Ok(rec);
    }
    let mut out = Vec::with_capacity(rec.len() + blob.len());
    out.extend_from_slice(&rec);
    out.extend_from_slice(blob);
    Ok(out)
}

fn meta_hash(key: &[u8], seed: u64) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64 ^ seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    for &b in key {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    h ^= h >> 33;
    h
}

fn random_meta_seed() -> u64 {
    let mut bytes = [0u8; 8];
    let n = unsafe {
        libc::getrandom(
            bytes.as_mut_ptr() as *mut libc::c_void,
            bytes.len(),
            0,
        )
    };
    if n == bytes.len() as isize {
        u64::from_le_bytes(bytes)
    } else {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        now ^ ((std::process::id() as u64) << 32) ^ 0x5eed_1234_abcd_ef01
    }
}

fn tomb_key(path: &[u8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(path.len() + 1);
    k.push(0);
    k.extend_from_slice(path);
    k
}

fn write_file_at(f: &File, off: u64, data: &[u8]) -> io::Result<()> {
    let rc = unsafe { libc::lseek(f.as_raw_fd(), off as libc::off_t, libc::SEEK_SET) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut w = f;
    w.write_all(data)
}

fn read_file_at(f: &File, off: u64, buf: &mut [u8]) -> io::Result<()> {
    let rc = unsafe { libc::lseek(f.as_raw_fd(), off as libc::off_t, libc::SEEK_SET) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut r = f;
    r.read_exact(buf)
}

fn file_len(f: &File) -> io::Result<u64> {
    let mut st: libc::stat64 = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(f.as_raw_fd(), &mut st as *mut libc::stat64 as *mut libc::stat) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(st.st_size as u64)
}

struct MetaMap {
    ptr: *mut libc::c_void,
    len: usize,
}

unsafe impl Send for MetaMap {}
unsafe impl Sync for MetaMap {}

impl MetaMap {
    fn new(fd: libc::c_int) -> io::Result<MetaMap> {
        let len = MAX_META_FILE_BYTES as usize;
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        if p == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(MetaMap {
            ptr: p,
            len,
        })
    }

    fn slice(&self, off: usize, len: usize) -> io::Result<&[u8]> {
        let end = off
            .checked_add(len)
            .ok_or_else(|| invalid_meta("metadata mapping offset overflow"))?;
        if end > self.len {
            return Err(invalid_meta("metadata mapping access out of range"));
        }
        Ok(unsafe {
            std::slice::from_raw_parts((self.ptr as *const u8).add(off), len)
        })
    }
}

impl Drop for MetaMap {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.ptr, self.len);
        }
    }
}

struct DiskMeta {
    meta: File,
    map: Option<MetaMap>,
    file_len: u64,
    compacted_len: u64,
    seed: u64,
    gen: u64,
    header_copy: u8,
    live_records: u32,
    tombstones: u32,
    xattr_bytes: u64,
    flags: u32,
    used_slots: u32,
    #[cfg(test)]
    fail_writes: bool,
    #[cfg(test)]
    fail_header_writes: bool,
}

struct MemoryMeta {
    overrides: HashMap<Vec<u8>, Override>,
    xattr_bytes: usize,
}

struct MetaStore {
    upper: File,
    disk: Option<DiskMeta>,
    mem: Option<MemoryMeta>,
    #[cfg(test)]
    fail_compaction: bool,
}

#[derive(Clone, Debug, Default)]
struct MetaFields {
    uid: Option<u32>,
    gid: Option<u32>,
    mode: Option<u32>,
    redirect: Option<Vec<u8>>,
}

struct MetaHeader {
    seed: u64,
    gen: u64,
    live_records: u32,
    tombstones: u32,
    xattr_bytes: u64,
    compacted_len: u64,
    flags: u32,
    used_slots: u32,
    format_version: u32,
}

struct RecordView<'a> {
    offset: u32,
    kind: u8,
    key: &'a [u8],
    meta: &'a [u8],
    xattr_off: u32,
    xattr_len: u32,
    xattr_crc: u32,
    xattr_bytes: u32,
}

struct SlotLookup {
    slot: usize,
    existing: Option<u32>,
}

struct XattrPatch<'a> {
    base_off: u32,
    base_len: u32,
    base_crc: u32,
    depth: u8,
    op: u8,
    name: &'a [u8],
    value: Option<&'a [u8]>,
}

fn parse_xattr_patch(blob: &[u8]) -> io::Result<XattrPatch<'_>> {
    if blob.len() < 15 || blob[0] != XATTR_BLOB_PATCH {
        return Err(invalid_meta("invalid metadata xattr patch header"));
    }
    let mut off = 1usize;
    let base_off = read_u32_le(blob, &mut off)?;
    let base_len = read_u32_le(blob, &mut off)?;
    let base_crc = read_u32_le(blob, &mut off)?;
    let depth = read_u8(blob, &mut off)?;
    let op = read_u8(blob, &mut off)?;
    let name = read_bytes(blob, &mut off, MAX_XATTR_NAME)?;
    if !valid_meta_xattr_name(name) {
        return Err(invalid_meta("invalid metadata xattr patch name"));
    }
    let value = match op {
        XATTR_OP_SET => Some(read_bytes(blob, &mut off, MAX_XATTR_VALUE)?),
        XATTR_OP_MASK | XATTR_OP_FORGET => None,
        _ => return Err(invalid_meta("unknown metadata xattr patch operation")),
    };
    if off != blob.len() {
        return Err(invalid_meta("trailing bytes in metadata xattr patch"));
    }
    if depth == 0 || depth > MAX_XATTR_PATCH_DEPTH {
        return Err(invalid_meta("metadata xattr patch depth out of range"));
    }
    if base_len == 0 {
        if base_off != 0 || base_crc != 0 {
            return Err(invalid_meta("metadata xattr patch empty base"));
        }
    } else if base_len as usize > MAX_XATTR_BLOB_BYTES {
        return Err(invalid_meta("metadata xattr patch base too large"));
    }
    Ok(XattrPatch {
        base_off,
        base_len,
        base_crc,
        depth,
        op,
        name,
        value,
    })
}

fn full_xattr_state(payload: &[u8], target: &[u8]) -> io::Result<(XattrState, usize)> {
    let mut off = 0usize;
    let mut xattr_total = 0usize;
    let mut state = XattrState::Absent;
    let mut present_names: HashSet<&[u8]> = HashSet::new();
    let count = read_u32_le(payload, &mut off)? as usize;
    if count > payload.len().saturating_sub(off) / 9 {
        return Err(invalid_meta("invalid xattr count"));
    }
    for _ in 0..count {
        let name = read_bytes(payload, &mut off, MAX_XATTR_NAME)?;
        if !valid_meta_xattr_name(name) {
            return Err(invalid_meta("invalid xattr name"));
        }
        if !present_names.insert(name) {
            return Err(invalid_meta("duplicate xattr"));
        }
        let value = read_bytes(payload, &mut off, MAX_XATTR_VALUE)?;
        if name == target {
            state = XattrState::Present(xattr_entry_bytes(name, value));
        }
        xattr_total = xattr_total.saturating_add(xattr_entry_bytes(name, value));
        if xattr_total > MAX_XATTR_BYTES {
            return Err(invalid_meta("metadata xattr cap exceeded"));
        }
    }
    let removed_count = read_u32_le(payload, &mut off)? as usize;
    if removed_count > payload.len().saturating_sub(off) / 5 {
        return Err(invalid_meta("invalid removed-xattr count"));
    }
    let mut removed_names: HashSet<&[u8]> = HashSet::new();
    for _ in 0..removed_count {
        let name = read_bytes(payload, &mut off, MAX_XATTR_NAME)?;
        if !valid_meta_xattr_name(name) {
            return Err(invalid_meta("invalid xattr name"));
        }
        if !removed_names.insert(name) {
            return Err(invalid_meta("duplicate removed xattr"));
        }
        if present_names.contains(name) {
            return Err(invalid_meta("xattr is both set and removed"));
        }
        if name == target && state == XattrState::Absent {
            state = XattrState::Masked;
        }
        xattr_total = xattr_total.saturating_add(name.len().saturating_add(4));
        if xattr_total > MAX_XATTR_BYTES {
            return Err(invalid_meta("metadata xattr cap exceeded"));
        }
    }
    if off != payload.len() {
        return Err(invalid_meta("trailing bytes in metadata xattr blob"));
    }
    if xattr_total == 0 {
        return Err(invalid_meta("empty metadata xattr blob"));
    }
    Ok((state, xattr_total))
}

impl DiskMeta {
    fn open(upper: &File) -> io::Result<DiskMeta> {
        let meta = open_in_root(
            upper,
            META_NAME,
            libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW,
            Some(0o660),
        )?;
        require_regular_file(&meta)?;
        let len = file_len(&meta)?;
        if len == 0 {
            return Ok(DiskMeta {
                meta,
                map: None,
                file_len: 0,
                compacted_len: META_DATA_START,
                seed: random_meta_seed(),
                gen: 0,
                header_copy: 0,
                live_records: 0,
                tombstones: 0,
                xattr_bytes: 0,
                flags: 0,
                used_slots: 0,
                #[cfg(test)]
                fail_writes: false,
                #[cfg(test)]
                fail_header_writes: false,
            });
        }
        if len < META_DATA_START || len > MAX_META_FILE_BYTES {
            return Err(invalid_meta("metadata file length is out of range"));
        }
        let mut copy_a = [0u8; META_HDR_COPY_LEN];
        let mut copy_b = [0u8; META_HDR_COPY_LEN];
        read_file_at(&meta, META_HDR_A_OFF, &mut copy_a)?;
        read_file_at(&meta, META_HDR_B_OFF, &mut copy_b)?;
        let ha = decode_meta_header(&copy_a, len);
        let hb = decode_meta_header(&copy_b, len);
        let (header, copy) = match (ha, hb) {
            (Ok(a), Ok(b)) => {
                if a.gen >= b.gen {
                    (a, 0u8)
                } else {
                    (b, 1u8)
                }
            }
            (Ok(a), Err(_)) => (a, 0u8),
            (Err(_), Ok(b)) => (b, 1u8),
            (Err(e), Err(_)) => return Err(e),
        };
        let map = MetaMap::new(meta.as_raw_fd())?;
        Ok(DiskMeta {
            meta,
            map: Some(map),
            file_len: len,
            compacted_len: header.compacted_len,
            seed: header.seed,
            gen: header.gen,
            header_copy: copy,
            live_records: header.live_records,
            tombstones: header.tombstones,
            xattr_bytes: header.xattr_bytes,
            flags: header.flags,
            used_slots: header.used_slots,
            #[cfg(test)]
            fail_writes: false,
            #[cfg(test)]
            fail_header_writes: false,
        })
    }

    fn bytes(&self, off: u64, len: usize) -> io::Result<&[u8]> {
        let end = off
            .checked_add(len as u64)
            .ok_or_else(|| invalid_meta("metadata offset overflow"))?;
        if end > self.file_len || end > MAX_META_FILE_BYTES {
            return Err(invalid_meta("metadata access past end of file"));
        }
        self.map
            .as_ref()
            .ok_or_else(|| invalid_meta("metadata file is not mapped"))?
            .slice(off as usize, len)
    }

    fn parse_record_at(&self, offset: u32) -> io::Result<RecordView<'_>> {
        let off = offset as u64;
        if off < META_DATA_START {
            return Err(invalid_meta("metadata record offset before data area"));
        }
        let hdr = self.bytes(off, META_REC_HEADER_LEN)?;
        if &hdr[..4] != &META_REC_MAGIC[..] {
            return Err(invalid_meta("bad metadata record magic"));
        }
        if hdr[5] != 0 {
            return Err(invalid_meta("bad metadata record header flags"));
        }
        let kind = hdr[4];
        let key_len = u16::from_le_bytes([hdr[6], hdr[7]]) as usize;
        let meta_len = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
        let xattr_off = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]);
        let xattr_len = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
        let xattr_crc = u32::from_le_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]);
        let xattr_bytes = u32::from_le_bytes([hdr[24], hdr[25], hdr[26], hdr[27]]);
        let crc = u32::from_le_bytes([hdr[28], hdr[29], hdr[30], hdr[31]]);
        if key_len > MAX_PATH_LEN + 1
            || meta_len > MAX_META_RECORD_BYTES
            || xattr_bytes as usize > MAX_XATTR_BYTES
        {
            return Err(invalid_meta("metadata record field exceeds its cap"));
        }
        let record_len = META_REC_HEADER_LEN
            .checked_add(key_len)
            .and_then(|v| v.checked_add(meta_len))
            .ok_or_else(|| invalid_meta("metadata record length overflow"))?;
        if record_len > MAX_META_RECORD_BYTES
            || record_len.saturating_add(xattr_len as usize) > MAX_META_RECORD_BYTES
        {
            return Err(invalid_meta("metadata record exceeds the record cap"));
        }
        if xattr_len == 0 {
            if xattr_off != 0 || xattr_crc != 0 || xattr_bytes != 0 {
                return Err(invalid_meta("metadata xattr reference without length"));
            }
        } else {
            if xattr_len as usize > MAX_XATTR_BLOB_BYTES {
                return Err(invalid_meta("metadata xattr blob exceeds the cap"));
            }
            let xend = (xattr_off as u64)
                .checked_add(xattr_len as u64)
                .ok_or_else(|| invalid_meta("metadata xattr offset overflow"))?;
            if (xattr_off as u64) < META_DATA_START
                || xend > self.file_len
                || xend > MAX_META_FILE_BYTES
            {
                return Err(invalid_meta("metadata xattr blob out of range"));
            }
        }
        let key_off = off
            .checked_add(META_REC_HEADER_LEN as u64)
            .ok_or_else(|| invalid_meta("metadata record offset overflow"))?;
        let key = self.bytes(key_off, key_len)?;
        let meta_off = key_off
            .checked_add(key_len as u64)
            .ok_or_else(|| invalid_meta("metadata record offset overflow"))?;
        let meta = self.bytes(meta_off, meta_len)?;
        let calc = crc32_parts(&[&hdr[..28], key, meta]);
        if calc != crc {
            return Err(invalid_meta("metadata record CRC mismatch"));
        }
        match kind {
            META_REC_LIVE => {
                if key.len() > MAX_PATH_LEN || !valid_meta_path(key) {
                    return Err(invalid_meta("invalid live metadata key"));
                }
            }
            META_REC_TOMB => {
                if key.is_empty() || key[0] != 0 || !valid_meta_path(&key[1..]) {
                    return Err(invalid_meta("invalid tombstone metadata key"));
                }
                if !meta.is_empty() || xattr_len != 0 {
                    return Err(invalid_meta("tombstone metadata carries a body"));
                }
            }
            META_REC_DEL => {
                if key.len() > MAX_PATH_LEN || !valid_meta_path(key) {
                    return Err(invalid_meta("invalid deletion metadata key"));
                }
                if !meta.is_empty() || xattr_len != 0 {
                    return Err(invalid_meta("deletion metadata carries a body"));
                }
            }
            _ => return Err(invalid_meta("unknown metadata record kind")),
        }
        Ok(RecordView {
            offset,
            kind,
            key,
            meta,
            xattr_off,
            xattr_len,
            xattr_crc,
            xattr_bytes,
        })
    }

    fn read_slot(&self, table_off: u64, idx: usize) -> io::Result<u32> {
        let off = table_off + (idx as u64) * 4;
        let b = self.bytes(off, 4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn probe_key(&self, key: &[u8]) -> io::Result<SlotLookup> {
        if self.map.is_none() {
            let slot = (meta_hash(key, self.seed) as usize) & (META_TABLE_SLOTS - 1);
            return Ok(SlotLookup {
                slot,
                existing: None,
            });
        }
        let mask = META_TABLE_SLOTS - 1;
        let mut idx = (meta_hash(key, self.seed) as usize) & mask;
        for _ in 0..META_TABLE_SLOTS {
            let off_a = self.read_slot(META_TABLE_A_OFF, idx)?;
            let off_b = self.read_slot(META_TABLE_B_OFF, idx)?;
            if off_a == 0 && off_b == 0 {
                return Ok(SlotLookup {
                    slot: idx,
                    existing: None,
                });
            }
            let mut best: Option<u32> = None;
            let mut any_valid = false;
            let mut first_err: Option<io::Error> = None;
            for off in [off_a, off_b] {
                if off == 0 {
                    continue;
                }
                match self.parse_record_at(off) {
                    Ok(rec) => {
                        any_valid = true;
                        if rec.key == key {
                            best = Some(best.map_or(rec.offset, |b| b.max(rec.offset)));
                        }
                    }
                    Err(e) => {
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                    }
                }
            }
            if let Some(off) = best {
                return Ok(SlotLookup {
                    slot: idx,
                    existing: Some(off),
                });
            }
            if !any_valid {
                if let Some(e) = first_err {
                    return Err(e);
                }
            }
            idx = (idx + 1) & mask;
        }
        Err(invalid_meta("metadata hash table is full"))
    }

    fn write_slot(&mut self, idx: usize, off: u32) -> io::Result<()> {
        let b = off.to_le_bytes();
        write_file_at(&self.meta, META_TABLE_A_OFF + (idx as u64) * 4, &b)?;
        write_file_at(&self.meta, META_TABLE_B_OFF + (idx as u64) * 4, &b)?;
        Ok(())
    }

    fn persist_header(&mut self) -> io::Result<()> {
        #[cfg(test)]
        if self.fail_header_writes {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "injected metadata header write failure",
            ));
        }
        self.gen = self
            .gen
            .checked_add(1)
            .ok_or_else(|| invalid_meta("metadata header generation overflow"))?;
        let next = if self.header_copy == 0 { 1 } else { 0 };
        let header = encode_meta_header(&MetaHeader {
            seed: self.seed,
            gen: self.gen,
            live_records: self.live_records,
            tombstones: self.tombstones,
            xattr_bytes: self.xattr_bytes,
            compacted_len: self.compacted_len,
            flags: self.flags,
            used_slots: self.used_slots,
            format_version: META_FORMAT_VERSION,
        });
        write_file_at(
            &self.meta,
            if next == 0 { META_HDR_A_OFF } else { META_HDR_B_OFF },
            &header,
        )?;
        self.header_copy = next;
        Ok(())
    }

    fn ensure_initialized(&mut self) -> io::Result<()> {
        if self.map.is_some() {
            return Ok(());
        }
        let rc = unsafe {
            libc::ftruncate(self.meta.as_raw_fd(), META_DATA_START as libc::off_t)
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        self.file_len = META_DATA_START;
        self.compacted_len = META_DATA_START;
        if self.gen == 0 {
            self.gen = 1;
        }
        self.header_copy = 0;
        let header = encode_meta_header(&MetaHeader {
            seed: self.seed,
            gen: self.gen,
            live_records: self.live_records,
            tombstones: self.tombstones,
            xattr_bytes: self.xattr_bytes,
            compacted_len: META_DATA_START,
            flags: self.flags,
            used_slots: self.used_slots,
            format_version: META_FORMAT_VERSION,
        });
        write_file_at(&self.meta, META_HDR_A_OFF, &header)?;
        write_file_at(&self.meta, META_HDR_B_OFF, &header)?;
        self.map = Some(MetaMap::new(self.meta.as_raw_fd())?);
        Ok(())
    }

    fn append_record(&mut self, frame: &[u8]) -> io::Result<u32> {
        #[cfg(test)]
        if self.fail_writes {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "injected metadata write failure",
            ));
        }
        self.ensure_initialized()?;
        let end = self.file_len;
        let new_len = end
            .checked_add(frame.len() as u64)
            .ok_or_else(|| invalid_meta("metadata size overflow"))?;
        if new_len > MAX_META_FILE_BYTES {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        let pos = unsafe { libc::lseek(self.meta.as_raw_fd(), 0, libc::SEEK_END) };
        if pos < 0 {
            return Err(io::Error::last_os_error());
        }
        if pos as u64 != end {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "metadata file length changed unexpectedly",
            ));
        }
        let mut w = &self.meta;
        w.write_all(frame)?;
        self.file_len = new_len;
        Ok(end as u32)
    }

    fn appended(&self) -> u64 {
        self.file_len.saturating_sub(self.compacted_len)
    }

    fn hidden_by_tombstone(&self, rel: &[u8], live_off: u32) -> io::Result<bool> {
        if self.tombstones == 0 || self.map.is_none() {
            return Ok(false);
        }
        let mut end = rel.len();
        loop {
            let key = tomb_key(&rel[..end]);
            let hit = self.probe_key(&key)?;
            if let Some(off) = hit.existing {
                if off > live_off {
                    let rec = self.parse_record_at(off)?;
                    if rec.kind == META_REC_TOMB {
                        return Ok(true);
                    }
                }
            }
            if end == 0 {
                break;
            }
            match rel[..end].iter().rposition(|&b| b == b'/') {
                Some(0) => break,
                Some(i) => end = i,
                None => break,
            }
        }
        Ok(false)
    }

    fn record_at_visible(&self, rel: &[u8]) -> io::Result<Option<(u32, u32)>> {
        if self.map.is_none() {
            return Ok(None);
        }
        let hit = self.probe_key(rel)?;
        let Some(off) = hit.existing else {
            return Ok(None);
        };
        let rec = self.parse_record_at(off)?;
        match rec.kind {
            META_REC_DEL => return Ok(None),
            META_REC_LIVE => {}
            _ => return Err(invalid_meta("metadata live key maps to a tombstone")),
        }
        let xb = rec.xattr_bytes;
        if self.hidden_by_tombstone(rel, off)? {
            return Ok(None);
        }
        Ok(Some((off, xb)))
    }

    fn checked_xattr_blob(&self, off: u32, len: u32, crc: u32) -> io::Result<&[u8]> {
        if len == 0 {
            if off != 0 || crc != 0 {
                return Err(invalid_meta("metadata empty xattr reference is nonzero"));
            }
            return Ok(&[]);
        }
        if len as usize > MAX_XATTR_BLOB_BYTES {
            return Err(invalid_meta("metadata xattr blob exceeds the cap"));
        }
        let end = (off as u64)
            .checked_add(len as u64)
            .ok_or_else(|| invalid_meta("metadata xattr offset overflow"))?;
        if (off as u64) < META_DATA_START || end > self.file_len || end > MAX_META_FILE_BYTES {
            return Err(invalid_meta("metadata xattr blob out of range"));
        }
        let blob = self.bytes(off as u64, len as usize)?;
        if crc32_ieee(blob) != crc {
            return Err(invalid_meta("metadata xattr CRC mismatch"));
        }
        Ok(blob)
    }

    fn resolve_xattr_blob_at(
        &self,
        off: u32,
        len: u32,
        crc: u32,
        depth: usize,
    ) -> io::Result<(HashMap<Vec<u8>, Vec<u8>>, HashSet<Vec<u8>>, usize)> {
        if len == 0 {
            if off != 0 || crc != 0 {
                return Err(invalid_meta("metadata empty xattr reference is nonzero"));
            }
            return Ok((HashMap::new(), HashSet::new(), 0));
        }
        if depth > MAX_XATTR_PATCH_DEPTH as usize {
            return Err(invalid_meta("metadata xattr patch chain too deep"));
        }
        let blob = self.checked_xattr_blob(off, len, crc)?;
        match blob[0] {
            XATTR_BLOB_FULL => decode_xattr_payload(&blob[1..]),
            XATTR_BLOB_PATCH => {
                let p = parse_xattr_patch(blob)?;
                if p.base_len > 0 && p.base_off >= off {
                    return Err(invalid_meta("metadata xattr patch cycle"));
                }
                let (mut xattrs, mut removed, _) = self.resolve_xattr_blob_at(
                    p.base_off,
                    p.base_len,
                    p.base_crc,
                    depth + 1,
                )?;
                match p.op {
                    XATTR_OP_SET => {
                        removed.remove(p.name);
                        xattrs.insert(
                            p.name.to_vec(),
                            p.value.expect("set value").to_vec(),
                        );
                    }
                    XATTR_OP_MASK => {
                        xattrs.remove(p.name);
                        removed.insert(p.name.to_vec());
                    }
                    XATTR_OP_FORGET => {
                        xattrs.remove(p.name);
                        removed.remove(p.name);
                    }
                    _ => return Err(invalid_meta("unknown metadata xattr patch op")),
                }
                let computed = xattr_parts_bytes(&xattrs, &removed);
                if computed > MAX_XATTR_BYTES {
                    return Err(invalid_meta("metadata xattr cap exceeded"));
                }
                Ok((xattrs, removed, computed))
            }
            _ => Err(invalid_meta("unknown metadata xattr blob kind")),
        }
    }

    fn xattr_state_at(
        &self,
        off: u32,
        len: u32,
        crc: u32,
        name: &[u8],
        depth: usize,
    ) -> io::Result<(XattrState, u8)> {
        if len == 0 {
            if off != 0 || crc != 0 {
                return Err(invalid_meta("metadata empty xattr reference is nonzero"));
            }
            return Ok((XattrState::Absent, 0));
        }
        if depth > MAX_XATTR_PATCH_DEPTH as usize {
            return Err(invalid_meta("metadata xattr patch chain too deep"));
        }
        let blob = self.checked_xattr_blob(off, len, crc)?;
        match blob[0] {
            XATTR_BLOB_FULL => {
                let (state, _) = full_xattr_state(&blob[1..], name)?;
                Ok((state, 0))
            }
            XATTR_BLOB_PATCH => {
                let p = parse_xattr_patch(blob)?;
                if p.name == name {
                    let state = match p.op {
                        XATTR_OP_SET => XattrState::Present(xattr_entry_bytes(
                            name,
                            p.value.expect("set value"),
                        )),
                        XATTR_OP_MASK => XattrState::Masked,
                        XATTR_OP_FORGET => XattrState::Absent,
                        _ => return Err(invalid_meta("unknown metadata xattr patch op")),
                    };
                    return Ok((state, p.depth));
                }
                if p.base_len > 0 && p.base_off >= off {
                    return Err(invalid_meta("metadata xattr patch cycle"));
                }
                let (state, base_depth) = self.xattr_state_at(
                    p.base_off,
                    p.base_len,
                    p.base_crc,
                    name,
                    depth + 1,
                )?;
                if p.depth != base_depth.saturating_add(1) {
                    return Err(invalid_meta("metadata xattr patch depth mismatch"));
                }
                Ok((state, p.depth))
            }
            _ => Err(invalid_meta("unknown metadata xattr blob kind")),
        }
    }

    fn decode_record(&self, rec: &RecordView<'_>) -> io::Result<(Override, usize)> {
        let fields = decode_override_meta(rec.meta)?;
        let (xattrs, xattr_removed, computed) = self.resolve_xattr_blob_at(
            rec.xattr_off,
            rec.xattr_len,
            rec.xattr_crc,
            0,
        )?;
        if computed > MAX_XATTR_BYTES || computed as u32 != rec.xattr_bytes {
            return Err(invalid_meta("metadata xattr accounting mismatch"));
        }
        Ok((
            Override {
                uid: fields.uid,
                gid: fields.gid,
                mode: fields.mode,
                redirect: fields.redirect,
                xattrs,
                xattr_removed,
            },
            computed,
        ))
    }

    fn get_override(&self, rel: &[u8]) -> io::Result<Option<Override>> {
        let Some((off, _xb)) = self.record_at_visible(rel)? else {
            return Ok(None);
        };
        let rec = self.parse_record_at(off)?;
        let (ov, _) = self.decode_record(&rec)?;
        Ok(Some(ov))
    }

    fn get_meta(&self, rel: &[u8]) -> io::Result<Option<MetaFields>> {
        let Some((off, _xb)) = self.record_at_visible(rel)? else {
            return Ok(None);
        };
        let rec = self.parse_record_at(off)?;
        let fields = decode_override_meta(rec.meta)?;
        Ok(Some(fields))
    }

    fn get_redirect(&self, rel: &[u8]) -> io::Result<Option<Vec<u8>>> {
        Ok(self.get_meta(rel)?.and_then(|m| m.redirect))
    }

    fn collect_visible(&self) -> io::Result<(Vec<(Vec<u8>, Override)>, u64)> {
        if self.map.is_none() {
            return Ok((Vec::new(), 0));
        }
        let mut live: HashMap<Vec<u8>, (u32, Override)> = HashMap::new();
        let mut tombs: HashMap<Vec<u8>, u32> = HashMap::new();
        let mut scanned_bytes = 0u64;
        let mut scanned_xattrs = 0u64;
        for idx in 0..META_TABLE_SLOTS {
            let off_a = self.read_slot(META_TABLE_A_OFF, idx)?;
            let off_b = self.read_slot(META_TABLE_B_OFF, idx)?;
            if off_a == 0 && off_b == 0 {
                continue;
            }
            let mut chosen: Option<RecordView<'_>> = None;
            let mut first_err: Option<io::Error> = None;
            for off in [off_a, off_b] {
                if off == 0 {
                    continue;
                }
                match self.parse_record_at(off) {
                    Ok(rec) => {
                        if let Some(cur) = chosen.as_ref() {
                            if cur.key != rec.key || cur.kind != rec.kind {
                                return Err(invalid_meta("metadata mirrors disagree"));
                            }
                            if rec.offset > cur.offset {
                                chosen = Some(rec);
                            }
                        } else {
                            chosen = Some(rec);
                        }
                    }
                    Err(e) => {
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                    }
                }
            }
            let Some(rec) = chosen else {
                if let Some(e) = first_err {
                    return Err(e);
                }
                continue;
            };
            if rec.kind == META_REC_TOMB {
                let path = rec.key[1..].to_vec();
                tombs
                    .entry(path)
                    .and_modify(|cur| *cur = (*cur).max(rec.offset))
                    .or_insert(rec.offset);
            } else if rec.kind == META_REC_LIVE {
                if live.len() >= MAX_META_ENTRIES {
                    return Err(io::Error::from_raw_os_error(libc::ENOSPC));
                }
                scanned_bytes = scanned_bytes.saturating_add(
                    (META_REC_HEADER_LEN + rec.key.len() + rec.meta.len()) as u64,
                );
                if scanned_bytes > MAX_META_FILE_BYTES {
                    return Err(invalid_meta("metadata live records exceed the file cap"));
                }
                let (ov, computed) = self.decode_record(&rec)?;
                scanned_xattrs = scanned_xattrs.saturating_add(computed as u64);
                if scanned_xattrs > MAX_XATTR_BYTES as u64 {
                    return Err(io::Error::from_raw_os_error(libc::ENOSPC));
                }
                if live
                    .insert(rec.key.to_vec(), (rec.offset, ov))
                    .is_some()
                {
                    return Err(invalid_meta("duplicate metadata key"));
                }
            }
        }
        let covered = |path: &[u8], off: u32| -> bool {
            let mut end = path.len();
            loop {
                if let Some(&toff) = tombs.get(&path[..end]) {
                    if toff > off {
                        return true;
                    }
                }
                if end == 0 {
                    return false;
                }
                match path[..end].iter().rposition(|&b| b == b'/') {
                    Some(0) => return false,
                    Some(i) => end = i,
                    None => return false,
                }
            }
        };
        let mut visible = Vec::with_capacity(live.len());
        let mut xattr_total = 0u64;
        for (path, (off, ov)) in live {
            if covered(&path, off) {
                continue;
            }
            xattr_total = xattr_total.saturating_add(override_xattr_bytes(&ov) as u64);
            visible.push((path, ov));
        }
        if visible.len() > MAX_META_ENTRIES || xattr_total > MAX_XATTR_BYTES as u64 {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        Ok((visible, xattr_total))
    }
}

impl MetaStore {
    fn open(upper: &File) -> io::Result<MetaStore> {
        let upper = upper.try_clone()?;
        let disk = DiskMeta::open(&upper)?;
        Ok(MetaStore {
            upper,
            disk: Some(disk),
            mem: None,
            #[cfg(test)]
            fail_compaction: false,
        })
    }

    fn has_redirects(&self) -> bool {
        if self.mem.is_some() {
            return self
                .mem
                .as_ref()
                .map(|m| m.overrides.values().any(|o| o.redirect.is_some()))
                .unwrap_or(false);
        }
        self.disk
            .as_ref()
            .map(|d| d.flags & META_HDR_FLAG_REDIRECTS != 0)
            .unwrap_or(false)
    }

    fn sync_meta(&mut self) {
        if let Some(d) = self.disk.as_ref() {
            let _ = unsafe { libc::fdatasync(d.meta.as_raw_fd()) };
        }
    }

    fn meta_file_clone(&self) -> io::Result<Option<File>> {
        match self.disk.as_ref() {
            Some(d) => Ok(Some(d.meta.try_clone()?)),
            None => Ok(None),
        }
    }

    fn degrade_to_memory(&mut self) -> io::Result<()> {
        if self.mem.is_some() {
            return Ok(());
        }
        let visible = match self.disk.as_ref() {
            Some(d) => d.collect_visible()?,
            None => (Vec::new(), 0),
        };
        let mut overrides = HashMap::new();
        for (path, ov) in visible.0 {
            overrides.insert(path, ov);
        }
        let xattr_bytes = visible.1 as usize;
        self.disk = None;
        self.mem = Some(MemoryMeta {
            overrides,
            xattr_bytes,
        });
        Ok(())
    }

    fn get_override(&self, rel: &[u8]) -> io::Result<Option<Override>> {
        if let Some(mem) = self.mem.as_ref() {
            return Ok(mem.overrides.get(rel).cloned());
        }
        match self.disk.as_ref() {
            Some(d) => d.get_override(rel),
            None => Ok(None),
        }
    }

    fn get_meta(&self, rel: &[u8]) -> io::Result<Option<MetaFields>> {
        if let Some(mem) = self.mem.as_ref() {
            return Ok(mem.overrides.get(rel).map(|ov| MetaFields {
                uid: ov.uid,
                gid: ov.gid,
                mode: ov.mode,
                redirect: ov.redirect.clone(),
            }));
        }
        match self.disk.as_ref() {
            Some(d) => d.get_meta(rel),
            None => Ok(None),
        }
    }

    fn get_redirect(&self, rel: &[u8]) -> io::Result<Option<Vec<u8>>> {
        if let Some(mem) = self.mem.as_ref() {
            return Ok(mem.overrides.get(rel).and_then(|ov| ov.redirect.clone()));
        }
        match self.disk.as_ref() {
            Some(d) => d.get_redirect(rel),
            None => Ok(None),
        }
    }

    fn live_record_count(&self) -> usize {
        if let Some(mem) = self.mem.as_ref() {
            mem.overrides.len()
        } else {
            self.disk.as_ref().map(|d| d.live_records as usize).unwrap_or(0)
        }
    }

    fn has_raw_live(&self, rel: &[u8]) -> io::Result<bool> {
        if let Some(mem) = self.mem.as_ref() {
            return Ok(mem.overrides.contains_key(rel));
        }
        match self.disk.as_ref() {
            Some(d) => {
                if d.map.is_none() {
                    return Ok(false);
                }
                let hit = d.probe_key(rel)?;
                match hit.existing {
                    Some(off) => {
                        let rec = d.parse_record_at(off)?;
                        match rec.kind {
                            META_REC_LIVE => Ok(true),
                            META_REC_DEL => Ok(false),
                            _ => Err(invalid_meta("metadata live key maps to a tombstone")),
                        }
                    }
                    None => Ok(false),
                }
            }
            None => Ok(false),
        }
    }

    fn ensure_table_room(&mut self, key: &[u8]) -> io::Result<()> {
        if self.mem.is_some() {
            return Ok(());
        }
        let (exists, used) = {
            let Some(d) = self.disk.as_ref() else {
                return Ok(());
            };
            let exists = if d.map.is_some() {
                d.probe_key(key)?.existing.is_some()
            } else {
                false
            };
            (exists, d.used_slots as usize)
        };
        if exists || used < META_TABLE_SLOTS * 3 / 4 {
            return Ok(());
        }
        if let Err(e) = self.compact() {
            if e.raw_os_error() == Some(libc::ENOSPC) || e.kind() != io::ErrorKind::InvalidData {
                debug!("overlay: metadata compaction failed: {e}");
                self.degrade_to_memory()?;
                return Ok(());
            }
            return Err(e);
        }
        Ok(())
    }

    fn ensure_entry_room(&mut self, rel: &[u8]) -> io::Result<bool> {
        if self.mem.is_some() {
            return Ok(self.has_raw_live(rel)? || self.live_record_count() < MAX_META_ENTRIES);
        }
        if self.has_raw_live(rel)? {
            return Ok(true);
        }
        if self.live_record_count() < MAX_META_ENTRIES {
            let occupied = self
                .disk
                .as_ref()
                .map(|d| d.used_slots as usize)
                .unwrap_or(0);
            if occupied < META_TABLE_SLOTS * 3 / 4 {
                return Ok(true);
            }
        }
        if let Err(e) = self.compact() {
            if e.raw_os_error() == Some(libc::ENOSPC) || e.kind() != io::ErrorKind::InvalidData {
                debug!("overlay: metadata compaction failed: {e}");
                self.degrade_to_memory()?;
                return Ok(self.has_raw_live(rel)? || self.live_record_count() < MAX_META_ENTRIES);
            }
            return Err(e);
        }
        Ok(self.has_raw_live(rel)? || self.live_record_count() < MAX_META_ENTRIES)
    }

    fn maybe_compact_for_append(&mut self, frame_len: usize) -> io::Result<()> {
        if self.mem.is_some() {
            return Ok(());
        }
        let Some(d) = self.disk.as_ref() else {
            return Ok(());
        };
        let needs = d.appended() >= MAX_META_CHURN_BYTES
            || d.file_len.saturating_add(frame_len as u64) > MAX_META_FILE_BYTES;
        if !needs {
            return Ok(());
        }
        self.compact()
    }

    fn maybe_compact_after_append(&mut self) {
        if self.mem.is_some() {
            return;
        }
        let over = self
            .disk
            .as_ref()
            .map(|d| d.appended() >= MAX_META_CHURN_BYTES)
            .unwrap_or(false);
        if !over {
            return;
        }
        if let Err(e) = self.compact() {
            debug!("overlay: metadata compaction failed: {e}");
            if let Err(de) = self.degrade_to_memory() {
                debug!("overlay: metadata degrade failed: {de}");
            }
        }
    }

    fn append_live_checked(
        &mut self,
        key: &[u8],
        meta: &[u8],
        blob: &[u8],
        xattr_bytes: u32,
    ) -> io::Result<(Option<u32>, u32, bool)> {
        let frame_len = META_REC_HEADER_LEN + key.len() + meta.len() + blob.len();
        if let Err(e) = self.maybe_compact_for_append(frame_len) {
            if e.raw_os_error() == Some(libc::ENOSPC) || e.kind() != io::ErrorKind::InvalidData {
                debug!("overlay: metadata compaction failed: {e}");
                return Err(io::Error::new(io::ErrorKind::WouldBlock, "degrade"));
            }
            return Err(e);
        }
        let d = self
            .disk
            .as_mut()
            .ok_or_else(|| invalid_meta("metadata disk backend missing"))?;
        let hit = d.probe_key(key)?;
        let (old_off, old_xattr) = match hit.existing {
            Some(off) => {
                let rec = d.parse_record_at(off)?;
                match rec.kind {
                    META_REC_LIVE => (Some(off), rec.xattr_bytes),
                    META_REC_DEL => (None, 0),
                    _ => return Err(invalid_meta("metadata live key maps to a tombstone")),
                }
            }
            None => (None, 0),
        };
        let slot_used = hit.existing.is_some();
        let slot = hit.slot;
        let start = if d.map.is_none() {
            META_DATA_START
        } else {
            d.file_len
        };
        let frame = encode_live_frame(key, meta, blob, xattr_bytes, start)?;
        let off = d.append_record(&frame)?;
        d.write_slot(slot, off)?;
        Ok((old_off, old_xattr, slot_used))
    }

    fn degrade_put_override(
        &mut self,
        rel: &[u8],
        ov: &Override,
        xb: usize,
    ) -> io::Result<()> {
        self.degrade_to_memory()?;
        let Some(mem) = self.mem.as_mut() else {
            return Err(invalid_meta("metadata backing missing"));
        };
        let old = mem
            .overrides
            .get(rel)
            .map(override_xattr_bytes)
            .unwrap_or(0);
        let total = mem.xattr_bytes.saturating_sub(old).saturating_add(xb);
        if total > MAX_XATTR_BYTES {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        mem.xattr_bytes = total;
        mem.overrides.insert(rel.to_vec(), ov.clone());
        Ok(())
    }

    fn put_override(&mut self, rel: &[u8], ov: &Override) -> io::Result<()> {
        if !valid_meta_path(rel) {
            return Err(einval());
        }
        let xb = override_xattr_bytes(ov);
        if xb > MAX_XATTR_BYTES {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        let mut meta = Vec::new();
        encode_override_meta(&mut meta, ov);
        let (xattr_blob, blob_bytes) = encode_xattr_blob(ov);
        if blob_bytes != xb {
            return Err(invalid_meta("metadata xattr encoding mismatch"));
        }
        if self.mem.is_some() {
            let Some(mem) = self.mem.as_mut() else {
                return Ok(());
            };
            let old_bytes = mem
                .overrides
                .get(rel)
                .map(override_xattr_bytes)
                .unwrap_or(0);
            let new_total = mem
                .xattr_bytes
                .saturating_sub(old_bytes)
                .saturating_add(xb);
            if new_total > MAX_XATTR_BYTES {
                return Err(io::Error::from_raw_os_error(libc::ENOSPC));
            }
            mem.xattr_bytes = new_total;
            mem.overrides.insert(rel.to_vec(), ov.clone());
            return Ok(());
        }
        let mut compacted_for_cap = false;
        loop {
            if ov.redirect.is_some() {
                let need_flag = self
                    .disk
                    .as_ref()
                    .map(|d| d.flags & META_HDR_FLAG_REDIRECTS == 0)
                    .unwrap_or(false);
                if need_flag {
                    let res = (|| -> io::Result<()> {
                        let d = self
                            .disk
                            .as_mut()
                            .ok_or_else(|| invalid_meta("metadata disk backend missing"))?;
                        d.flags |= META_HDR_FLAG_REDIRECTS;
                        d.persist_header()
                    })();
                    match res {
                        Ok(()) => {}
                        Err(e) if e.kind() == io::ErrorKind::InvalidData => return Err(e),
                        Err(e) => {
                            debug!("overlay: metadata header write failed: {e}");
                            return self.degrade_put_override(rel, ov, xb);
                        }
                    }
                }
            }
            let after = {
                let d = self
                    .disk
                    .as_ref()
                    .ok_or_else(|| invalid_meta("metadata disk backend missing"))?;
                let old_xb = if d.map.is_none() {
                    0
                } else {
                    let hit = d.probe_key(rel)?;
                    match hit.existing {
                        Some(off) => {
                            let rec = d.parse_record_at(off)?;
                            match rec.kind {
                                META_REC_LIVE => rec.xattr_bytes as u64,
                                META_REC_DEL => 0,
                                _ => {
                                    return Err(invalid_meta(
                                        "metadata live key maps to a tombstone",
                                    ));
                                }
                            }
                        }
                        None => 0,
                    }
                };
                d.xattr_bytes
                    .saturating_sub(old_xb)
                    .saturating_add(xb as u64)
            };
            if after > MAX_XATTR_BYTES as u64 {
                if compacted_for_cap {
                    return Err(io::Error::from_raw_os_error(libc::ENOSPC));
                }
                compacted_for_cap = true;
                match self.compact() {
                    Ok(()) => continue,
                    Err(e) if e.kind() == io::ErrorKind::InvalidData => return Err(e),
                    Err(e) => {
                        debug!("overlay: metadata compaction failed: {e}");
                        return self.degrade_put_override(rel, ov, xb);
                    }
                }
            }
            let appended = self.append_live_checked(
                rel,
                &meta,
                &xattr_blob,
                xb as u32,
            );
            let (old_off, old_xattr, slot_used) = match appended {
                Ok(values) => values,
                Err(e) if e.kind() == io::ErrorKind::InvalidData => return Err(e),
                Err(e) => {
                    debug!("overlay: metadata write failed: {e}");
                    return self.degrade_put_override(rel, ov, xb);
                }
            };
            let stats = (|| -> io::Result<()> {
                let d = self
                    .disk
                    .as_mut()
                    .ok_or_else(|| invalid_meta("metadata disk backend missing"))?;
                let old_existed = old_off.is_some();
                if !old_existed {
                    d.live_records = d.live_records.saturating_add(1);
                }
                if !slot_used {
                    d.used_slots = d.used_slots.saturating_add(1);
                }
                d.xattr_bytes = d
                    .xattr_bytes
                    .saturating_sub(old_xattr as u64)
                    .saturating_add(xb as u64);
                let mut changed = !old_existed || old_xattr != xb as u32 || !slot_used;
                if ov.redirect.is_some() && d.flags & META_HDR_FLAG_REDIRECTS == 0 {
                    d.flags |= META_HDR_FLAG_REDIRECTS;
                    changed = true;
                }
                if changed {
                    d.persist_header()?;
                }
                Ok(())
            })();
            match stats {
                Ok(()) => {
                    self.maybe_compact_after_append();
                    return Ok(());
                }
                Err(e) if e.kind() == io::ErrorKind::InvalidData => return Err(e),
                Err(e) => {
                    debug!("overlay: metadata header write failed: {e}");
                    return self.degrade_put_override(rel, ov, xb);
                }
            }
        }
    }

    fn xattr_state(&self, rel: &[u8], name: &[u8]) -> io::Result<XattrState> {
        if let Some(mem) = self.mem.as_ref() {
            if let Some(ov) = mem.overrides.get(rel) {
                if let Some(value) = ov.xattrs.get(name) {
                    return Ok(XattrState::Present(xattr_entry_bytes(name, value)));
                }
                if ov.xattr_removed.contains(name) {
                    return Ok(XattrState::Masked);
                }
            }
            return Ok(XattrState::Absent);
        }
        let Some(d) = self.disk.as_ref() else {
            return Ok(XattrState::Absent);
        };
        let Some((off, _)) = d.record_at_visible(rel)? else {
            return Ok(XattrState::Absent);
        };
        let rec = d.parse_record_at(off)?;
        if rec.xattr_len == 0 {
            return Ok(XattrState::Absent);
        }
        Ok(d.xattr_state_at(rec.xattr_off, rec.xattr_len, rec.xattr_crc, name, 0)?
            .0)
    }

    fn apply_xattr_mem(&mut self, rel: &[u8], op: &XattrOp) -> io::Result<()> {
        let Some(mem) = self.mem.as_mut() else {
            return Err(invalid_meta("metadata memory backend missing"));
        };
        let name = op.name();
        let old_entry = mem
            .overrides
            .get(rel)
            .map(|ov| {
                if let Some(value) = ov.xattrs.get(name) {
                    xattr_entry_bytes(name, value)
                } else if ov.xattr_removed.contains(name) {
                    name.len().saturating_add(4)
                } else {
                    0
                }
            })
            .unwrap_or(0);
        let new_entry = op.new_entry_bytes();
        let total = mem
            .xattr_bytes
            .saturating_sub(old_entry)
            .saturating_add(new_entry);
        if total > MAX_XATTR_BYTES {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        let ov = mem.overrides.entry(rel.to_vec()).or_default();
        op.apply(&mut ov.xattrs, &mut ov.xattr_removed);
        mem.xattr_bytes = total;
        Ok(())
    }

    fn degrade_update_xattr(&mut self, rel: &[u8], op: &XattrOp) -> io::Result<()> {
        self.degrade_to_memory()?;
        self.apply_xattr_mem(rel, op)
    }

    fn update_xattr(&mut self, rel: &[u8], op: XattrOp) -> io::Result<()> {
        if !valid_meta_path(rel) {
            return Err(einval());
        }
        let name = op.name().to_vec();
        if !valid_meta_xattr_name(&name) {
            return Err(io::Error::from_raw_os_error(libc::E2BIG));
        }
        if let XattrOp::Set(_, value) = &op {
            if value.len() > MAX_XATTR_VALUE {
                return Err(io::Error::from_raw_os_error(libc::E2BIG));
            }
        }
        if self.mem.is_some() {
            return self.apply_xattr_mem(rel, &op);
        }
        let patch_len = 15usize
            + 4
            + name.len()
            + match &op {
                XattrOp::Set(_, value) => 4 + value.len(),
                _ => 0,
            };
        let worst_len = META_REC_HEADER_LEN + rel.len() + 8192 + patch_len;
        if let Err(e) = self.maybe_compact_for_append(worst_len) {
            if e.kind() == io::ErrorKind::InvalidData {
                return Err(e);
            }
            debug!("overlay: metadata compaction failed: {e}");
            return self.degrade_update_xattr(rel, &op);
        }
        let current = {
            let d = self
                .disk
                .as_ref()
                .ok_or_else(|| invalid_meta("metadata disk backend missing"))?;
            if d.map.is_none() {
                None
            } else {
                match d.probe_key(rel)?.existing {
                    Some(off) => {
                        let rec = d.parse_record_at(off)?;
                        match rec.kind {
                            META_REC_LIVE => Some((
                                rec.meta.to_vec(),
                                rec.xattr_off,
                                rec.xattr_len,
                                rec.xattr_crc,
                                rec.xattr_bytes,
                                d.xattr_bytes,
                            )),
                            META_REC_DEL => None,
                            _ => {
                                return Err(invalid_meta(
                                    "metadata live key maps to a tombstone",
                                ));
                            }
                        }
                    }
                    None => None,
                }
            }
        };
        let Some((meta, xoff, xlen, xcrc, old_xb, global_xb)) = current else {
            let mut ov = Override::default();
            op.apply(&mut ov.xattrs, &mut ov.xattr_removed);
            return self.put_override(rel, &ov);
        };
        let (state, depth) = {
            let d = self
                .disk
                .as_ref()
                .ok_or_else(|| invalid_meta("metadata disk backend missing"))?;
            if xlen == 0 {
                (XattrState::Absent, 0)
            } else {
                d.xattr_state_at(xoff, xlen, xcrc, &name, 0)?
            }
        };
        let old_entry = old_entry_bytes(state, &name);
        let new_entry = op.new_entry_bytes();
        let new_xb_signed = old_xb as i64 - old_entry as i64 + new_entry as i64;
        if new_xb_signed < 0 || new_xb_signed > MAX_XATTR_BYTES as i64 {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        let new_xb = new_xb_signed as u32;
        let new_global = global_xb
            .saturating_sub(old_xb as u64)
            .saturating_add(new_xb as u64);
        if new_global > MAX_XATTR_BYTES as u64 {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        if depth >= MAX_XATTR_PATCH_DEPTH {
            let mut ov = self.get_override(rel)?.unwrap_or_default();
            op.apply(&mut ov.xattrs, &mut ov.xattr_removed);
            return self.put_override(rel, &ov);
        }
        let mut blob = Vec::with_capacity(patch_len);
        blob.push(XATTR_BLOB_PATCH);
        if xlen == 0 {
            put_u32(&mut blob, 0);
            put_u32(&mut blob, 0);
            put_u32(&mut blob, 0);
        } else {
            put_u32(&mut blob, xoff);
            put_u32(&mut blob, xlen);
            put_u32(&mut blob, xcrc);
        }
        blob.push(depth + 1);
        match &op {
            XattrOp::Set(name, value) => {
                blob.push(XATTR_OP_SET);
                put_bytes(&mut blob, name);
                put_bytes(&mut blob, value);
            }
            XattrOp::Mask(name) => {
                blob.push(XATTR_OP_MASK);
                put_bytes(&mut blob, name);
            }
            XattrOp::Forget(name) => {
                blob.push(XATTR_OP_FORGET);
                put_bytes(&mut blob, name);
            }
        }
        let appended = self.append_live_checked(rel, &meta, &blob, new_xb);
        let (old_off, old_xattr, slot_used) = match appended {
            Ok(values) => values,
            Err(e) if e.kind() == io::ErrorKind::InvalidData => return Err(e),
            Err(e) => {
                debug!("overlay: metadata xattr write failed: {e}");
                return self.degrade_update_xattr(rel, &op);
            }
        };
        let stats = (|| -> io::Result<()> {
            let d = self
                .disk
                .as_mut()
                .ok_or_else(|| invalid_meta("metadata disk backend missing"))?;
            let old_existed = old_off.is_some();
            if !old_existed {
                d.live_records = d.live_records.saturating_add(1);
            }
            if !slot_used {
                d.used_slots = d.used_slots.saturating_add(1);
            }
            d.xattr_bytes = d
                .xattr_bytes
                .saturating_sub(old_xattr as u64)
                .saturating_add(new_xb as u64);
            let changed = !old_existed
                || !slot_used
                || old_xattr != new_xb
                || new_global != d.xattr_bytes;
            if changed {
                d.persist_header()?;
            }
            Ok(())
        })();
        match stats {
            Ok(()) => {
                self.maybe_compact_after_append();
                Ok(())
            }
            Err(e) if e.kind() == io::ErrorKind::InvalidData => Err(e),
            Err(e) => {
                debug!("overlay: metadata xattr header write failed: {e}");
                self.degrade_update_xattr(rel, &op)
            }
        }
    }

    fn degrade_update_meta(&mut self, rel: &[u8], fields: &MetaFields) -> io::Result<()> {
        self.degrade_to_memory()?;
        let Some(mem) = self.mem.as_mut() else {
            return Err(invalid_meta("metadata backing missing"));
        };
        let ov = mem.overrides.entry(rel.to_vec()).or_default();
        ov.uid = fields.uid;
        ov.gid = fields.gid;
        ov.mode = fields.mode;
        ov.redirect = fields.redirect.clone();
        Ok(())
    }

    fn update_meta_fields(
        &mut self,
        rel: &[u8],
        f: impl FnOnce(&mut MetaFields),
    ) -> io::Result<()> {
        if !valid_meta_path(rel) {
            return Err(einval());
        }
        if let Some(mem) = self.mem.as_mut() {
            let ov = mem.overrides.entry(rel.to_vec()).or_default();
            let mut fields = MetaFields {
                uid: ov.uid,
                gid: ov.gid,
                mode: ov.mode,
                redirect: ov.redirect.clone(),
            };
            f(&mut fields);
            ov.uid = fields.uid;
            ov.gid = fields.gid;
            ov.mode = fields.mode;
            ov.redirect = fields.redirect;
            return Ok(());
        }
        let mut fields = self.get_meta(rel)?.unwrap_or_default();
        f(&mut fields);
        let mut meta = Vec::new();
        encode_meta_fields(&mut meta, &fields);
        let record_len = META_REC_HEADER_LEN + rel.len() + meta.len();
        if let Err(e) = self.maybe_compact_for_append(record_len) {
            if e.kind() == io::ErrorKind::InvalidData {
                return Err(e);
            }
            debug!("overlay: metadata compaction failed: {e}");
            return self.degrade_update_meta(rel, &fields);
        }
        let (slot, slot_used, old_exists, xattr_off, xattr_len, xattr_crc, xattr_bytes) = {
            let d = self
                .disk
                .as_ref()
                .ok_or_else(|| invalid_meta("metadata disk backend missing"))?;
            if d.map.is_none() {
                let slot = (meta_hash(rel, d.seed) as usize) & (META_TABLE_SLOTS - 1);
                (slot, false, false, 0, 0, 0, 0)
            } else {
                let hit = d.probe_key(rel)?;
                match hit.existing {
                    Some(off) => {
                        let rec = d.parse_record_at(off)?;
                        match rec.kind {
                            META_REC_LIVE => (
                                hit.slot,
                                true,
                                true,
                                rec.xattr_off,
                                rec.xattr_len,
                                rec.xattr_crc,
                                rec.xattr_bytes,
                            ),
                            META_REC_DEL => (hit.slot, true, false, 0, 0, 0, 0),
                            _ => {
                                return Err(invalid_meta(
                                    "metadata live key maps to a tombstone",
                                ));
                            }
                        }
                    }
                    None => (hit.slot, false, false, 0, 0, 0, 0),
                }
            }
        };
        let frame =
            encode_live_record_at(rel, &meta, xattr_off, xattr_len, xattr_crc, xattr_bytes)?;
        let result = (|| -> io::Result<()> {
            let d = self
                .disk
                .as_mut()
                .ok_or_else(|| invalid_meta("metadata disk backend missing"))?;
            let off = d.append_record(&frame)?;
            d.write_slot(slot, off)?;
            if !old_exists {
                d.live_records = d.live_records.saturating_add(1);
            }
            if !slot_used {
                d.used_slots = d.used_slots.saturating_add(1);
            }
            let mut changed = !old_exists || !slot_used;
            if fields.redirect.is_some() && d.flags & META_HDR_FLAG_REDIRECTS == 0 {
                d.flags |= META_HDR_FLAG_REDIRECTS;
                changed = true;
            }
            if changed {
                d.persist_header()?;
            }
            Ok(())
        })();
        match result {
            Ok(()) => {
                self.maybe_compact_after_append();
                Ok(())
            }
            Err(e) if e.kind() == io::ErrorKind::InvalidData => Err(e),
            Err(e) => {
                debug!("overlay: metadata field update failed: {e}");
                self.degrade_update_meta(rel, &fields)
            }
        }
    }

    fn degrade_remove_tree(&mut self, rel: &[u8]) -> io::Result<()> {
        self.degrade_to_memory()?;
        if let Some(mem) = self.mem.as_mut() {
            let mut prefix = rel.to_vec();
            prefix.push(b'/');
            let keys: Vec<Vec<u8>> = mem
                .overrides
                .keys()
                .filter(|k| k.as_slice() == rel || k.starts_with(&prefix))
                .cloned()
                .collect();
            for k in keys {
                if let Some(ov) = mem.overrides.remove(&k) {
                    mem.xattr_bytes = mem
                        .xattr_bytes
                        .saturating_sub(override_xattr_bytes(&ov));
                }
            }
        }
        Ok(())
    }

    fn degrade_remove_exact(&mut self, rel: &[u8]) -> io::Result<()> {
        self.degrade_to_memory()?;
        if let Some(mem) = self.mem.as_mut() {
            if let Some(ov) = mem.overrides.remove(rel) {
                mem.xattr_bytes = mem
                    .xattr_bytes
                    .saturating_sub(override_xattr_bytes(&ov));
            }
        }
        Ok(())
    }

    fn add_tombstone(&mut self, rel: &[u8]) -> io::Result<()> {
        if !valid_meta_path(rel) {
            return Err(einval());
        }
        if self.mem.is_some() {
            return self.degrade_remove_tree(rel);
        }
        let key = tomb_key(rel);
        if let Some(d) = self.disk.as_mut() {
            if let Err(e) = d.ensure_initialized() {
                debug!("overlay: metadata initialization failed: {e}");
                return self.degrade_remove_tree(rel);
            }
        }
        self.ensure_table_room(&key)?;
        if self.mem.is_some() {
            return self.degrade_remove_tree(rel);
        }
        let frame = encode_meta_record(&key, META_REC_TOMB, &[], 0)?;
        let result = (|| -> io::Result<()> {
            if let Err(e) = self.maybe_compact_for_append(frame.len()) {
                if e.kind() == io::ErrorKind::InvalidData {
                    return Err(e);
                }
                return Err(io::Error::new(io::ErrorKind::WouldBlock, "degrade"));
            }
            let (slot, existed, slot_used) = {
                let d = self
                    .disk
                    .as_ref()
                    .ok_or_else(|| invalid_meta("metadata disk backend missing"))?;
                if d.map.is_some() {
                    let hit = d.probe_key(&key)?;
                    let existed = match hit.existing {
                        Some(off) => {
                            let rec = d.parse_record_at(off)?;
                            if rec.kind != META_REC_TOMB {
                                return Err(invalid_meta("metadata tombstone key kind mismatch"));
                            }
                            true
                        }
                        None => false,
                    };
                    (hit.slot, existed, hit.existing.is_some())
                } else {
                    let slot =
                        (meta_hash(&key, d.seed) as usize) & (META_TABLE_SLOTS - 1);
                    (slot, false, false)
                }
            };
            if !existed || !slot_used {
                let stats = (|| -> io::Result<()> {
                    let d = self
                        .disk
                        .as_mut()
                        .ok_or_else(|| invalid_meta("metadata disk backend missing"))?;
                    if !existed {
                        d.tombstones = d.tombstones.saturating_add(1);
                    }
                    if !slot_used {
                        d.used_slots = d.used_slots.saturating_add(1);
                    }
                    d.persist_header()
                })();
                stats?;
            }
            let d = self
                .disk
                .as_mut()
                .ok_or_else(|| invalid_meta("metadata disk backend missing"))?;
            let off = d.append_record(&frame)?;
            d.write_slot(slot, off)?;
            Ok(())
        })();
        match result {
            Ok(()) => {
                self.maybe_compact_after_append();
                Ok(())
            }
            Err(e) if e.kind() == io::ErrorKind::InvalidData => Err(e),
            Err(e) => {
                debug!("overlay: metadata tombstone write failed: {e}");
                self.degrade_remove_tree(rel)
            }
        }
    }

    fn remove_exact(&mut self, rel: &[u8]) -> io::Result<()> {
        if !valid_meta_path(rel) {
            return Err(einval());
        }
        if self.mem.is_some() {
            return self.degrade_remove_exact(rel);
        }
        let frame = encode_meta_record(rel, META_REC_DEL, &[], 0)?;
        let result = (|| -> io::Result<()> {
            let d = self
                .disk
                .as_ref()
                .ok_or_else(|| invalid_meta("metadata disk backend missing"))?;
            if d.map.is_none() {
                return Ok(());
            }
            let hit = d.probe_key(rel)?;
            let Some(off) = hit.existing else {
                return Ok(());
            };
            let rec = d.parse_record_at(off)?;
            if rec.kind == META_REC_DEL {
                return Ok(());
            }
            if rec.kind != META_REC_LIVE {
                return Err(invalid_meta("metadata live key maps to a tombstone"));
            }
            if let Err(e) = self.maybe_compact_for_append(frame.len()) {
                if e.kind() == io::ErrorKind::InvalidData {
                    return Err(e);
                }
                return Err(io::Error::new(io::ErrorKind::WouldBlock, "degrade"));
            }
            let d = self
                .disk
                .as_mut()
                .ok_or_else(|| invalid_meta("metadata disk backend missing"))?;
            let hit = d.probe_key(rel)?;
            let Some(off) = hit.existing else {
                return Ok(());
            };
            let rec = d.parse_record_at(off)?;
            if rec.kind == META_REC_DEL {
                return Ok(());
            }
            if rec.kind != META_REC_LIVE {
                return Err(invalid_meta("metadata live key maps to a tombstone"));
            }
            let old_xattr = rec.xattr_bytes as u64;
            let slot = hit.slot;
            let new_off = d.append_record(&frame)?;
            d.write_slot(slot, new_off)?;
            d.live_records = d.live_records.saturating_sub(1);
            d.xattr_bytes = d.xattr_bytes.saturating_sub(old_xattr);
            if let Err(e) = d.persist_header() {
                return Err(e);
            }
            Ok(())
        })();
        match result {
            Ok(()) => {
                self.maybe_compact_after_append();
                Ok(())
            }
            Err(e) if e.kind() == io::ErrorKind::InvalidData => Err(e),
            Err(e) => {
                debug!("overlay: metadata deletion write failed: {e}");
                self.degrade_remove_exact(rel)
            }
        }
    }

    fn remove_tree(&mut self, rel: &[u8]) -> io::Result<()> {
        self.add_tombstone(rel)
    }

    fn visible_entries_with_prefix(&self, rel: &[u8]) -> io::Result<Vec<(Vec<u8>, Override)>> {
        if let Some(mem) = self.mem.as_ref() {
            let mut prefix = rel.to_vec();
            prefix.push(b'/');
            return Ok(mem
                .overrides
                .iter()
                .filter(|(k, _)| k.as_slice() == rel || k.starts_with(&prefix))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect());
        }
        let Some(d) = self.disk.as_ref() else {
            return Ok(Vec::new());
        };
        let (visible, _) = d.collect_visible()?;
        let mut prefix = rel.to_vec();
        prefix.push(b'/');
        Ok(visible
            .into_iter()
            .filter(|(k, _)| k.as_slice() == rel || k.starts_with(&prefix))
            .collect())
    }

    #[cfg(test)]
    fn visible_count(&self) -> io::Result<usize> {
        if let Some(mem) = self.mem.as_ref() {
            return Ok(mem.overrides.len());
        }
        match self.disk.as_ref() {
            Some(d) => Ok(d.collect_visible()?.0.len()),
            None => Ok(0),
        }
    }

    fn compact(&mut self) -> io::Result<()> {
        #[cfg(test)]
        if self.fail_compaction {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "injected metadata compaction failure",
            ));
        }
        if self.mem.is_some() {
            return Ok(());
        }
        let (mut visible, xattr_total) = {
            let d = self
                .disk
                .as_ref()
                .ok_or_else(|| invalid_meta("metadata disk backend missing"))?;
            d.collect_visible()?
        };
        if visible.len() > MAX_META_ENTRIES {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        visible.sort_by(|a, b| a.0.cmp(&b.0));
        let mut entries: Vec<(Vec<u8>, Vec<u8>, Vec<u8>, u32)> =
            Vec::with_capacity(visible.len());
        let mut live_bytes = 0u64;
        for (path, ov) in &visible {
            let mut meta = Vec::new();
            encode_override_meta(&mut meta, ov);
            let (blob, xb) = encode_xattr_blob(ov);
            if xb != override_xattr_bytes(ov) {
                return Err(invalid_meta("metadata xattr encoding mismatch"));
            }
            let rec_len = META_REC_HEADER_LEN + path.len() + meta.len() + blob.len();
            live_bytes = live_bytes.saturating_add(rec_len as u64);
            if live_bytes > MAX_SNAPSHOT_BYTES {
                return Err(io::Error::from_raw_os_error(libc::ENOSPC));
            }
            entries.push((path.clone(), meta, blob, xb as u32));
        }
        let tmp = open_in_root(
            &self.upper,
            META_TMP_NAME,
            libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC | libc::O_NOFOLLOW,
            Some(0o660),
        )?;
        require_regular_file(&tmp)?;
        let (seed, gen) = {
            let d = self
                .disk
                .as_ref()
                .ok_or_else(|| invalid_meta("metadata disk backend missing"))?;
            let gen = d
                .gen
                .checked_add(1)
                .ok_or_else(|| invalid_meta("metadata generation overflow"))?;
            (d.seed, gen)
        };
        let result = (|| -> io::Result<()> {
            let rc = unsafe { libc::ftruncate(tmp.as_raw_fd(), META_DATA_START as libc::off_t) };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
            let rc = unsafe {
                libc::lseek(tmp.as_raw_fd(), META_DATA_START as libc::off_t, libc::SEEK_SET)
            };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
            let mut table = vec![0u8; META_TABLE_BYTES];
            let mut off = META_DATA_START;
            let mut w = &tmp;
            for (path, meta, blob, xb) in &entries {
                let frame = encode_live_frame(path, meta, blob, *xb, off)?;
                let hash = meta_hash(path, seed);
                let mut idx = (hash as usize) & (META_TABLE_SLOTS - 1);
                while u32::from_le_bytes([
                    table[idx * 4],
                    table[idx * 4 + 1],
                    table[idx * 4 + 2],
                    table[idx * 4 + 3],
                ]) != 0
                {
                    idx = (idx + 1) & (META_TABLE_SLOTS - 1);
                }
                table[idx * 4..idx * 4 + 4].copy_from_slice(&(off as u32).to_le_bytes());
                w.write_all(&frame)?;
                off = off
                    .checked_add(frame.len() as u64)
                    .ok_or_else(|| invalid_meta("metadata size overflow"))?;
            }
            let mut flags = 0u32;
            if visible.iter().any(|(_, ov)| ov.redirect.is_some()) {
                flags |= META_HDR_FLAG_REDIRECTS;
            }
            let header = encode_meta_header(&MetaHeader {
                seed,
                gen,
                live_records: entries.len() as u32,
                tombstones: 0,
                xattr_bytes: xattr_total,
                compacted_len: off,
                flags,
                used_slots: entries.len() as u32,
                format_version: META_FORMAT_VERSION,
            });
            write_file_at(&tmp, META_HDR_A_OFF, &header)?;
            write_file_at(&tmp, META_HDR_B_OFF, &header)?;
            write_file_at(&tmp, META_TABLE_A_OFF, &table)?;
            write_file_at(&tmp, META_TABLE_B_OFF, &table)?;
            if unsafe { libc::fdatasync(tmp.as_raw_fd()) } < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        })();
        if let Err(e) = result {
            let _ = unlink_at(&self.upper, META_TMP_NAME, 0);
            return Err(e);
        }
        drop(tmp);
        rename_at(&self.upper, META_TMP_NAME, META_NAME, 0)?;
        if let Ok(dir) = open_in_root(
            &self.upper,
            b"",
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            None,
        ) {
            let _ = unsafe { libc::fsync(dir.as_raw_fd()) };
        }
        let mut new_disk = DiskMeta::open(&self.upper)?;
        new_disk.header_copy = 0;
        self.disk = Some(new_disk);
        Ok(())
    }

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
        // validating/mapping the metadata store must not block root lookups
        // or the outgoing tenant's teardown. The returned handle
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
                (file.try_clone()?, ov.meta.meta_file_clone()?)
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
            // attach. Degraded in-memory metadata has no file to sync.
            if let Some(meta) = meta {
                let _ = unsafe { libc::fdatasync(meta.as_raw_fd()) };
            }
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
            // The volume-root view is synthetic: only the metadata store
            // needs a durability push.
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
