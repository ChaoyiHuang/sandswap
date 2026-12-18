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
//! * Upper metadata is untrusted input; metadata CRC/format errors fail
//!   closed (only a torn final WAL frame is ignored).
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
#[path = "sandswapfs_meta.rs"]
mod metadata;
use metadata::{load_meta, OverrideTable, MAX_INDEX_BYTES, MAX_REPLAY_WORK, WAL_LINK, WAL_MOVE};

const META_HEADER_LEN: usize = 28;
const STAMP_NAME: &[u8] = b".sandswap-template";
const OPAQUE_NAME: &[u8] = b".sandswap-opaque";
const WH_PREFIX: &[u8] = b".wh.";
const TMP_PREFIX: &[u8] = b".sandswap-tmp-";
/// A toolchain, SDK, two Linux trees and build output measured 222,062
/// live paths and 14.46 MiB of encoded entries. Bound both independently.
/// The small page directory is accounted for separately.
const MAX_SNAPSHOT_BYTES: u64 = 64 << 20;
const MAX_META_ENTRIES: usize = 524_288;
const MAX_WAL_BYTES: u64 = 2 << 20;
const MAX_XATTR_NAME: usize = 255;
const MAX_XATTR_VALUE: usize = 64 << 10;
/// Aggregate cap over virtual xattrs and masked-lower-xattr names, including
/// their encoded name/value bytes and length prefixes.
const MAX_XATTR_BYTES: usize = 4 << 20;
const MAX_PATH_LEN: usize = 4096;
/// Upper bound for one binary WAL payload (largest legal xattr value plus
/// path/name/length overhead).
const MAX_META_RECORD_BYTES: usize = 256 << 10;
/// Bound the entire file before reading the index or the WAL.
const MAX_META_FILE_BYTES: u64 = (META_HEADER_LEN as u64)
    + MAX_SNAPSHOT_BYTES
    + MAX_INDEX_BYTES as u64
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
    // A read-only handle can still pin the template after later copy-up.
    File {
        file: File,
        inode: u64,
        upper: bool,
    },
    Dir {
        entries: Arc<Vec<OwnedDirEntry>>,
        inode: u64,
    },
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
    overrides: OverrideTable,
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
    /// Identity and timestamps before reading the prepared snapshot and WAL.
    prepared_meta: std::fs::Metadata,
    meta_dirty: bool,
    replay_work: usize,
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

        let meta = open_in_root(
            &upper,
            META_NAME,
            libc::O_RDWR | libc::O_CREAT | libc::O_APPEND,
            Some(0o660),
        )?;
        require_regular_file(&meta)?;
        let prepared_meta = meta.metadata()?;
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
            prepared_meta,
            meta_dirty: false,
            replay_work: loaded.replay_work,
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

    // Path operations may only resolve live names. Unlinked files are
    // accessible exclusively through a matching, still-open handle.
    fn live_inode(&self, id: u64) -> io::Result<&OInode> {
        let ino = self.inode(id)?;
        if ino.deleted {
            return Err(enoent());
        }
        Ok(ino)
    }

    fn file_handle(&self, inode: u64, handle: Option<u64>) -> io::Result<(&File, bool)> {
        match self.handles.get(&handle.ok_or_else(enoent)?) {
            Some(OHandle::File {
                file,
                inode: id,
                upper,
            }) if *id == inode => Ok((file, *upper)),
            _ => Err(io::Error::from_raw_os_error(libc::EBADF)),
        }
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
        if let Some(ov) = self.overrides.get(rel)? {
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
        let ov = if ino.deleted {
            ino.saved.as_ref().map(|(o, _)| o)
        } else {
            self.overrides.get(&ino.rel)?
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
        Ok(())
    }

    /// Resolve the lower-layer path backing a logical path, following the
    /// longest ancestor origin redirect (if any).
    fn lower_path(&self, rel: &[u8]) -> io::Result<Vec<u8>> {
        if rel.is_empty() {
            return Ok(Vec::new());
        }
        let mut end = rel.len();
        loop {
            if let Some(redir) = self
                .overrides
                .get(&rel[..end])?
                .and_then(|o| o.redirect.as_ref())
            {
                if end == rel.len() {
                    return Ok(redir.clone());
                }
                let mut out = redir.clone();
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

    #[cfg(test)]
    fn record_override(&mut self, rel: &[u8], f: impl FnOnce(&mut Override)) -> io::Result<()> {
        let mut ov = Override::default();
        f(&mut ov);
        self.with_meta(&wal_meta(rel, &ov), |_| Ok(()))
    }

    fn record_xattr_set(&mut self, rel: &[u8], name: &[u8], value: &[u8]) -> io::Result<()> {
        if !valid_meta_xattr_name(name) || value.len() > MAX_XATTR_VALUE {
            return Err(io::Error::from_raw_os_error(libc::E2BIG));
        }
        self.with_meta(&wal_xattr_set(rel, name, value), |_| Ok(()))
    }

    fn record_xattr_removed(&mut self, rel: &[u8], name: &[u8]) -> io::Result<()> {
        if !valid_meta_xattr_name(name) {
            return Err(io::Error::from_raw_os_error(libc::E2BIG));
        }
        self.with_meta(&wal_xattr_remove(rel, name), |_| Ok(()))
    }

    fn check_meta(&self) -> io::Result<()> {
        self.overrides.health.check()
    }

    // Preparation runs outside the filter lock. Check both the directory
    // entry and the version we decoded, including a same-inode WAL append.
    fn verify_prepared_meta(&self, volume_dir: &Path) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let upper = self.upper.metadata()?;
        let current = std::fs::symlink_metadata(volume_dir.join("rootfs-upper"))?;
        let named = stat_at(&self.upper, META_NAME)?;
        let fd = self.meta.metadata()?;
        let before = &self.prepared_meta;
        if (upper.dev(), upper.ino()) != (current.dev(), current.ino())
            || fd.nlink() == 0
            || (fd.dev(), fd.ino()) != (named.st_dev, named.st_ino)
            || fd.len() != before.len()
            || fd.modified()? != before.modified()?
            || (fd.ctime(), fd.ctime_nsec()) != (before.ctime(), before.ctime_nsec())
        {
            return Err(io::Error::from_raw_os_error(libc::ESTALE));
        }
        Ok(())
    }

    /// Reserve the full change and append it before publishing a name or
    /// changing the live view. No other writer can interleave under the
    /// overlay lock. A refused namespace operation rolls back its WAL frame.
    fn with_meta<T>(
        &mut self,
        payload: &[u8],
        op: impl FnOnce(&File) -> io::Result<T>,
    ) -> io::Result<T> {
        self.check_meta()?;
        if payload.is_empty() {
            return op(&self.upper);
        }
        if payload.len() > MAX_META_RECORD_BYTES {
            return Err(io::Error::from_raw_os_error(libc::E2BIG));
        }
        let mut change = self.overrides.prepare(payload)?;
        if change.is_empty() {
            return op(&self.upper);
        }
        let frame = self.overrides.frame(payload, &change);
        if self.meta_appended + frame.len() as u64 > MAX_WAL_BYTES
            || self.replay_work + change.work > MAX_REPLAY_WORK
        {
            // Release a potentially large move before rewriting the snapshot.
            // Pin the affected pages again under the new index before publish.
            drop(change);
            self.compact_meta()
                .map_err(|e| self.overrides.health.fail(e))?;
            change = self.overrides.prepare(payload)?;
        }
        let result = (|| -> io::Result<u64> {
            self.prepare_meta_append()?;
            self.meta_dirty = true;
            let before = self.meta.metadata()?.len();
            if let Err(e) = self.meta.write_all(&frame) {
                // Remove any partial frame. Even if truncation fails, an
                // incomplete final frame is ignored on the next activation.
                let _ = self.meta.set_len(before);
                return Err(e);
            }
            Ok(before)
        })();
        let before = result.map_err(|e| self.overrides.health.fail(e))?;
        let value = match op(&self.upper) {
            Ok(value) => value,
            Err(e) => {
                if let Err(rollback) = self.meta.set_len(before) {
                    return Err(self.overrides.health.fail(rollback));
                }
                return Err(e);
            }
        };
        self.meta_appended += frame.len() as u64;
        self.replay_work += change.work;
        self.overrides.commit(change);
        Ok(value)
    }

    /// Set the creator and the guest-visible mode together, including when
    /// host group access must be wider than the guest requested.
    fn create_meta(rel: &[u8], mode: Option<u32>, uid: u32, gid: u32) -> Vec<u8> {
        if mode.is_none() && uid == 0 && gid == 0 {
            return Vec::new();
        }
        let mut ov = Override {
            mode,
            ..Default::default()
        };
        if uid != 0 || gid != 0 {
            ov.uid = Some(uid);
            ov.gid = Some(gid);
        }
        wal_meta(rel, &ov)
    }

    fn copy_mode(&self, rel: &[u8], shown: u32, host: u32) -> io::Result<Option<u32>> {
        Ok(
            (shown != host & 0o7777 && !self.overrides.get(rel)?.is_some_and(|o| o.mode.is_some()))
                .then_some(shown),
        )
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
            let header = metadata::indexed_header(0, 0, &[]);
            self.meta.write_all(&header)?;
            self.meta_initialized = true;
            self.meta_appended = 0;
        }
        Ok(())
    }

    fn compact_meta(&mut self) -> io::Result<()> {
        let (header, index, body) = self.overrides.snapshot()?;
        let dir = open_in_root(
            &self.upper,
            b"",
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            None,
        )?;
        match unlink_at(&self.upper, META_TMP_NAME, 0) {
            Err(e) if !err_is(&e, libc::ENOENT) => return Err(e),
            _ => {}
        }
        // Keep the new append handle open across rename. A failed reopen
        // must never leave a writer appending to the unlinked old inode.
        let mut tmp = open_in_root(
            &self.upper,
            META_TMP_NAME,
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_APPEND | libc::O_NOFOLLOW,
            Some(0o660),
        )?;
        let publish: io::Result<OverrideTable> = (|| {
            tmp.write_all(&header)?;
            tmp.write_all(&index)?;
            tmp.write_all(&body)?;
            tmp.sync_data()?;
            let mut next = load_meta(&tmp)?.overrides;
            next.health = self.overrides.health.clone();
            rename_at(&self.upper, META_TMP_NAME, META_NAME, 0)?;
            Ok(next)
        })();
        self.overrides = publish.map_err(|e| {
            let _ = unlink_at(&self.upper, META_TMP_NAME, 0);
            e
        })?;
        self.meta = tmp;
        self.meta_dirty = false;
        self.meta_appended = 0;
        self.replay_work = 0;
        self.meta_truncate_to = None;
        self.meta_initialized = true;
        dir.sync_all()
    }

    fn sync_meta(&self) -> io::Result<()> {
        self.overrides.health.sync(&self.meta)
    }

    fn finish_meta(&self) -> io::Result<()> {
        // Never compact under the filter lock. Clean leases need no RPC,
        // but a previously detected error still disqualifies this VM.
        if self.meta_dirty {
            self.sync_meta()
        } else {
            self.check_meta()
        }
    }

    /// Directory fsync: persist the upper directory's entries (creates,
    /// renames) and the virtual metadata store, matching the passthrough's
    /// fsyncdir semantics that the overlay previously no-oped. A lower-only
    /// directory has no host-side changes; the meta sync still covers the
    /// overrides recorded under it.
    fn fsyncdir(&mut self, inode: u64, _datasync: bool) -> io::Result<()> {
        let ino = self.live_inode(inode)?.clone();
        if ino.kind != libc::S_IFDIR {
            return Err(enotdir());
        }
        match open_in_root(
            &self.upper,
            &ino.rel,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            None,
        ) {
            // Some shared filesystems reject fdatasync on a directory.
            Ok(dir) => dir.sync_all()?,
            Err(e) if err_is(&e, libc::ENOENT) && !ino.in_upper => {}
            Err(e) => return Err(e),
        }
        self.sync_meta()
    }

    fn lower_xattr_exists(&self, rel: &[u8], name: &[u8]) -> io::Result<bool> {
        let lower_rel = self.lower_path(rel)?;
        Ok(
            match open_in_root(
                &self.lower,
                &lower_rel,
                libc::O_RDONLY | libc::O_NONBLOCK,
                None,
            ) {
                Ok(f) => xattr_len(f.as_raw_fd(), name).is_some(),
                Err(_) => false,
            },
        )
    }

    fn xattr_get(&mut self, inode: u64, name: &[u8], size: u32) -> io::Result<GetxattrReply> {
        let ino = self.inode(inode)?.clone();
        if ino.deleted {
            return Err(enodata());
        }
        if ino.kind == libc::S_IFLNK {
            return Err(eopnotsupp());
        }
        if let Some(ov) = self.overrides.get(&ino.rel)? {
            if let Some(v) = ov.xattrs.get(name) {
                return reply_xattr(v, size);
            }
            if ov.xattr_removed.contains(name) {
                return Err(enodata());
            }
        }
        if ino.in_lower {
            let lower_rel = self.lower_path(&ino.rel)?;
            if let Ok(f) = open_in_root(
                &self.lower,
                &lower_rel,
                libc::O_RDONLY | libc::O_NONBLOCK,
                None,
            ) {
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
            if let Ok(f) = open_in_root(
                &self.lower,
                &lower_rel,
                libc::O_RDONLY | libc::O_NONBLOCK,
                None,
            ) {
                if let Ok(list) = fd_list_xattrs(f.as_raw_fd()) {
                    names.extend(list);
                }
            }
        }
        if let Some(ov) = self.overrides.get(&ino.rel)? {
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
        let fields = self.overrides.get(&ino.rel)?;
        let masked = fields.is_some_and(|o| o.xattr_removed.contains(name));
        let virt = fields.is_some_and(|o| o.xattrs.contains_key(name));
        let exists =
            virt || (!masked && ino.in_lower && self.lower_xattr_exists(&ino.rel, name)?);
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
        let fields = self.overrides.get(&ino.rel)?;
        let masked = fields.is_some_and(|o| o.xattr_removed.contains(name));
        let virt = fields.is_some_and(|o| o.xattrs.contains_key(name));
        let lower = !masked && ino.in_lower && self.lower_xattr_exists(&ino.rel, name)?;
        if !virt && !lower {
            return Err(enodata());
        }
        if lower {
            self.record_xattr_removed(&ino.rel, name)
        } else {
            let mut payload = wal_xattr_remove(&ino.rel, name);
            payload[0] = metadata::WAL_FORGET_XATTR;
            self.with_meta(&payload, |_| Ok(()))
        }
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
        Ok(self.visible_lower(parent_rel, name)?.is_some())
    }

    fn is_opaque(&self, rel: &[u8]) -> bool {
        let p = join_rel(rel, OPAQUE_NAME);
        stat_at(&self.upper, &p).is_ok()
    }

    fn lower_stat(&self, path: &[u8]) -> io::Result<Option<libc::stat64>> {
        match stat_at(&self.lower, path) {
            Ok(st) => Ok(Some(st)),
            Err(e) if err_is(&e, libc::ENOENT) || err_is(&e, libc::ENOTDIR) => Ok(None),
            Err(e) => Err(e),
        }
    }

    // The entry that would reappear if the upper name went away. A
    // redirect belongs to the moving directory, never to its old name.
    fn visible_lower(&self, parent: &[u8], name: &[u8]) -> io::Result<Option<libc::stat64>> {
        if self.is_opaque(parent) || self.has_whiteout(parent, name) {
            return Ok(None);
        }
        self.lower_stat(&join_rel(&self.lower_path(parent)?, name))
    }

    // An opaque parent masks its own lower children. A directory moved
    // into it retains its explicit origin, but never inherits the lower
    // directory at the destination. Whiteouts and the directory's own
    // opaque marker still take precedence.
    fn merged_dir_lower(
        &self,
        rel: &[u8],
        opaque: bool,
    ) -> io::Result<Option<(Vec<u8>, libc::stat64)>> {
        if opaque {
            return Ok(None);
        }
        let (parent, name) = split_rel(rel)?;
        if self.has_whiteout(parent, name) {
            return Ok(None);
        }
        let path = match self.overrides.get(rel)?.and_then(|o| o.redirect.as_ref()) {
            Some(origin) => origin.clone(),
            None if self.is_opaque(parent) => return Ok(None),
            None => join_rel(&self.lower_path(parent)?, name),
        };
        Ok(self
            .lower_stat(&path)?
            .filter(|st| st.st_mode & libc::S_IFMT == libc::S_IFDIR)
            .map(|st| (path, st)))
    }

    fn lookup(&mut self, parent: u64, name: &[u8]) -> io::Result<Entry> {
        if is_internal_name(name) {
            return Err(enoent());
        }
        let parent_rel = self.live_inode(parent)?.rel.clone();
        let rel = join_rel(&parent_rel, name);
        let up = stat_at(&self.upper, &rel).ok();
        let upper_dir = up.is_some_and(|st| st.st_mode & libc::S_IFMT == libc::S_IFDIR);
        let opaque = upper_dir && self.is_opaque(&rel);
        let low = if upper_dir {
            self.merged_dir_lower(&rel, opaque)?.map(|(_, st)| st)
        } else {
            self.visible_lower(&parent_rel, name)?
        };
        let mut attr = up.or(low).ok_or_else(enoent)?;
        let kind = attr.st_mode & libc::S_IFMT;
        let id = self.inode_for(&rel, kind, up.is_some(), low.is_some(), opaque)?;
        if upper_dir {
            if let Some(base) = low {
                attr.st_mode = base.st_mode;
            }
        }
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
            if let Ok(mut st) = stat_at(&self.upper, &ino.rel) {
                if ino.kind == libc::S_IFDIR && ino.in_lower && !ino.opaque {
                    if let Some(lower) = self
                        .lower_stat(&self.lower_path(&ino.rel)?)?
                        .filter(|lower| lower.st_mode & libc::S_IFMT == libc::S_IFDIR)
                    {
                        st.st_mode = lower.st_mode;
                    }
                }
                return Ok(st);
            }
        }
        if ino.in_lower {
            let lower_rel = self.lower_path(&ino.rel)?;
            if let Ok(st) = stat_at(&self.lower, &lower_rel) {
                return Ok(st);
            }
        }
        Err(enoent())
    }

    fn getattr(
        &mut self,
        inode: u64,
        handle: Option<u64>,
    ) -> io::Result<(libc::stat64, Duration)> {
        let ino = self.inode(inode)?;
        let mut st = if ino.deleted {
            let (file, _) = self.file_handle(inode, handle)?;
            stat_at(file, b"")?
        } else {
            self.current_stat(ino)?
        };
        self.present_inode(&mut st, ino)?;
        Ok((st, ATTR_TIMEOUT))
    }

    fn ensure_upper(&mut self, inode: u64, truncate: bool) -> io::Result<()> {
        let ino = self.live_inode(inode)?.clone();
        if ino.in_upper {
            return Ok(());
        }
        if ino.kind == libc::S_IFDIR {
            return Err(eisdir());
        }
        let lower_rel = self.lower_path(&ino.rel)?;
        self.ensure_upper_for_rel_at(&ino.rel, &lower_rel, truncate)?;
        let ino = self.inode_mut(inode)?;
        ino.in_upper = true;
        Ok(())
    }

    // Keep the whiteout in place until the replacement exists. A failing
    // marker removal rolls back both the new object and the pending frame.
    // The overlay lock excludes lookups throughout this operation.
    fn publish_entry(
        &mut self,
        rel: &[u8],
        payload: &[u8],
        directory: bool,
        create: impl FnOnce(&File) -> io::Result<()>,
    ) -> io::Result<()> {
        let (parent, name) = split_rel(rel)?;
        self.with_meta(payload, |upper| {
            create(upper)?;
            if let Err(e) = remove_whiteout(upper, parent, name) {
                let cleanup = if directory {
                    remove_tree(upper, rel)
                } else {
                    unlink_at(upper, rel, 0)
                };
                log_cleanup(cleanup);
                return Err(e);
            }
            Ok(())
        })
    }

    fn ensure_upper_for_rel(&mut self, rel: &[u8]) -> io::Result<()> {
        let lower_rel = self.lower_path(rel)?;
        self.ensure_upper_for_rel_at(rel, &lower_rel, false)
    }

    // A path-based copy-up may precede the cached inode's refresh.
    // Never replace an upper file or treat a failed stat as absence.
    fn copy_up_source(&mut self, rel: &[u8], lower_rel: &[u8]) -> io::Result<Option<libc::stat64>> {
        match stat_at(&self.upper, rel) {
            Ok(_) => return Ok(None),
            Err(e) if err_is(&e, libc::ENOENT) => {}
            Err(e) => return Err(e),
        }
        let st = stat_at(&self.lower, lower_rel)?;
        ensure_upper_dir(self, split_rel(rel)?.0)?;
        Ok(Some(st))
    }

    fn ensure_upper_for_rel_at(
        &mut self,
        rel: &[u8],
        lower_rel: &[u8],
        truncate: bool,
    ) -> io::Result<()> {
        let Some(st) = self.copy_up_source(rel, lower_rel)? else {
            return Ok(());
        };
        match st.st_mode & libc::S_IFMT {
            libc::S_IFLNK => {
                let target = readlink_at(&self.lower, lower_rel)?;
                let target = CString::new(target).map_err(|_| einval())?;
                self.publish_entry(rel, &[], false, |upper| symlink_at(upper, rel, &target))?;
            }
            libc::S_IFDIR => {
                // A merged directory keeps its lower children. Recursively
                // publishing them would leave partial state on failure.
                let shown = st.st_mode & 0o7777;
                let host = host_mode(shown, true);
                let mode = self.copy_mode(rel, shown, host)?;
                let payload = Self::create_meta(rel, mode, 0, 0);
                self.publish_entry(rel, &payload, true, |upper| {
                    make_upper_dir(upper, rel, host)
                })?;
            }
            libc::S_IFREG => self.copy_up_file(
                rel,
                lower_rel,
                st.st_mode,
                truncate.then_some(0),
                Override::default(),
                None,
            )?,
            _ => return Err(eopnotsupp()),
        }
        Ok(())
    }

    // Price the final virtual fields once. Only publish the temporary
    // inode after its data, host permissions and requested times are ready.
    fn copy_up_file(
        &mut self,
        rel: &[u8],
        lower_rel: &[u8],
        lower_mode: u32,
        size: Option<u64>,
        mut fields: Override,
        times: Option<[libc::timespec; 2]>,
    ) -> io::Result<()> {
        let shown = lower_mode & 0o7777;
        let host = host_mode(shown, false);
        if fields.mode.is_none() {
            fields.mode = self.copy_mode(rel, shown, host)?;
        }
        let payload = wal_meta(rel, &fields);
        let src = if size == Some(0) {
            None
        } else {
            Some(open_in_root(&self.lower, lower_rel, libc::O_RDONLY, None)?)
        };
        self.publish_entry(rel, &payload, false, |upper| {
            let (tmp, dst) = reserve_temp(rel, |path| {
                open_in_root(
                    upper,
                    path,
                    libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
                    Some(0o660),
                )
            })?;
            let result = (|| {
                if let Some(src) = src {
                    copy_fd(&src, &dst, size.unwrap_or(u64::MAX))?;
                    if let Some(size) = size {
                        dst.set_len(size)?;
                    }
                }
                if unsafe { libc::fchmod(dst.as_raw_fd(), host) } < 0 {
                    return Err(io::Error::last_os_error());
                }
                if let Some(tv) = times {
                    if unsafe { libc::futimens(dst.as_raw_fd(), tv.as_ptr()) } < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                rename_at(upper, &tmp, rel, libc::RENAME_NOREPLACE)
            })();
            if result.is_err() {
                log_cleanup(unlink_at(upper, &tmp, 0));
            }
            result
        })
    }

    fn attr_times(attr: &libc::stat64, valid: SetattrValid) -> [libc::timespec; 2] {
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
        tv
    }

    fn setattr_unlinked(
        &mut self,
        inode: u64,
        handle: Option<u64>,
        attr: &libc::stat64,
        valid: SetattrValid,
        fields: Override,
    ) -> io::Result<(libc::stat64, Duration)> {
        let (file, upper) = self.file_handle(inode, handle)?;
        let times = valid.intersects(
            SetattrValid::ATIME
                | SetattrValid::MTIME
                | SetattrValid::ATIME_NOW
                | SetattrValid::MTIME_NOW,
        );
        // Never apply host mutations to an fd opened on the template.
        if !upper && (times || valid.contains(SetattrValid::SIZE)) {
            return Err(io::Error::from_raw_os_error(libc::EROFS));
        }
        if valid.contains(SetattrValid::SIZE) {
            if unsafe { libc::ftruncate(file.as_raw_fd(), attr.st_size) } < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        if times {
            let tv = Self::attr_times(attr, valid);
            if unsafe { libc::futimens(file.as_raw_fd(), tv.as_ptr()) } < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        let (saved, _) = self.inode_mut(inode)?.saved.as_mut().ok_or_else(enoent)?;
        saved.mode = fields.mode.or(saved.mode);
        saved.uid = fields.uid.or(saved.uid);
        saved.gid = fields.gid.or(saved.gid);
        self.getattr(inode, handle)
    }

    fn setattr(
        &mut self,
        inode: u64,
        attr: libc::stat64,
        handle: Option<u64>,
        valid: SetattrValid,
    ) -> io::Result<(libc::stat64, Duration)> {
        let ino = self.inode(inode)?.clone();
        if ino.deleted && handle.is_none() {
            return Err(enoent());
        }
        if ino.kind == libc::S_IFLNK
            && valid.intersects(
                SetattrValid::MODE | SetattrValid::SIZE | SetattrValid::CTIME,
            )
        {
            return Err(eopnotsupp());
        }
        let mut fields = Override::default();
        if valid.contains(SetattrValid::MODE) {
            fields.mode = Some(attr.st_mode as u32 & 0o7777);
        }
        if valid.contains(SetattrValid::KILL_SUIDGID) {
            let mode = match fields.mode {
                Some(mode) => mode,
                None => self.getattr(inode, handle)?.0.st_mode & 0o7777,
            };
            fields.mode = Some(mode & !0o6000);
        }
        if valid.contains(SetattrValid::UID) && attr.st_uid != u32::MAX {
            fields.uid = Some(attr.st_uid);
        }
        if valid.contains(SetattrValid::GID) && attr.st_gid != u32::MAX {
            fields.gid = Some(attr.st_gid);
        }
        if ino.deleted {
            return self.setattr_unlinked(inode, handle, &attr, valid, fields);
        }
        let times = valid
            .intersects(
                SetattrValid::ATIME
                    | SetattrValid::MTIME
                    | SetattrValid::ATIME_NOW
                    | SetattrValid::MTIME_NOW,
            )
            .then(|| Self::attr_times(&attr, valid));
        let resize = valid.contains(SetattrValid::SIZE);
        if resize && attr.st_size < 0 {
            return Err(einval());
        }
        if resize && !ino.in_upper {
            if ino.kind == libc::S_IFDIR {
                return Err(eisdir());
            }
            if ino.kind != libc::S_IFREG {
                return Err(eopnotsupp());
            }
            let lower_rel = self.lower_path(&ino.rel)?;
            if let Some(lower) = self.copy_up_source(&ino.rel, &lower_rel)? {
                if lower.st_mode & libc::S_IFMT != libc::S_IFREG {
                    return Err(io::Error::from_raw_os_error(libc::ESTALE));
                }
                self.copy_up_file(
                    &ino.rel,
                    &lower_rel,
                    lower.st_mode,
                    Some(attr.st_size as u64),
                    fields,
                    times,
                )?;
                self.inode_mut(inode)?.in_upper = true;
                return self.getattr(inode, handle);
            }
            self.inode_mut(inode)?.in_upper = true;
        }
        let payload = wal_meta(&ino.rel, &fields);
        if resize {
            self.with_meta(&payload, |upper| {
                let f = open_in_root(upper, &ino.rel, libc::O_WRONLY | libc::O_NOFOLLOW, None)?;
                if unsafe { libc::ftruncate(f.as_raw_fd(), attr.st_size) } < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            })?;
        } else if !payload.is_empty() {
            self.with_meta(&payload, |_| Ok(()))?;
        }
        if let Some(tv) = times.filter(|_| ino.in_upper || resize) {
            let (dir, name) = open_parent(&self.upper, &ino.rel)?;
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
        self.getattr(inode, handle)
    }

    fn open_file(&mut self, inode: u64, flags: u32) -> io::Result<(Option<u64>, OpenOptions)> {
        let ino = self.live_inode(inode)?;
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
            (&self.lower, self.lower_path(&ino.rel)?)
        };
        let file = open_in_root(root, &path, flags as i32, None)?;
        let local = alloc_ovl_handle_local();
        self.handles.insert(
            local,
            OHandle::File {
                file,
                inode,
                upper: ino.in_upper,
            },
        );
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
        let parent_rel = self.live_inode(parent)?.rel.clone();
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
        if up
            .or(low)
            .is_some_and(|st| st.st_mode & libc::S_IFMT == libc::S_IFDIR)
        {
            return Err(eisdir());
        }
        // Preserve an existing inode's owner and mode, even on O_TRUNC.
        // Publish the copy before lookup so CREATE also returns the new size.
        if up.is_none() && low.is_some() {
            self.ensure_upper_for_rel_at(&rel, &lower_rel, flags & libc::O_TRUNC as u32 != 0)?;
        } else if !exists {
            ensure_upper_dir(self, &parent_rel)?;
            let requested = (mode & !umask) & 0o7777;
            let host = host_mode(requested, false);
            let payload = Self::create_meta(
                &rel,
                (requested != host & 0o7777).then_some(requested),
                uid,
                gid,
            );
            self.publish_entry(&rel, &payload, false, |upper| {
                let f = open_in_root(
                    upper,
                    &rel,
                    (flags as i32) | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW,
                    Some(host),
                )?;
                if unsafe { libc::fchmod(f.as_raw_fd(), host) } < 0 {
                    let e = io::Error::last_os_error();
                    log_cleanup(unlink_at(upper, &rel, 0));
                    return Err(e);
                }
                Ok(())
            })?;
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
        let parent_rel = self.live_inode(parent)?.rel.clone();
        let rel = join_rel(&parent_rel, name);
        if self.exists_merged(&parent_rel, name)? {
            return Err(io::Error::from_raw_os_error(libc::EEXIST));
        }
        ensure_upper_dir(self, &parent_rel)?;
        let requested = (mode & !umask) & 0o7777;
        let host = host_mode(requested, true);
        let payload = Self::create_meta(
            &rel,
            (requested != host & 0o7777).then_some(requested),
            uid,
            gid,
        );
        self.publish_entry(&rel, &payload, true, |upper| {
            make_upper_dir(upper, &rel, host)?;
            if let Err(e) = mark_opaque(upper, &rel) {
                log_cleanup(remove_tree(upper, &rel));
                return Err(e);
            }
            Ok(())
        })?;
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
        let parent_rel = self.live_inode(parent)?.rel.clone();
        if self.exists_merged(&parent_rel, name)? {
            return Err(io::Error::from_raw_os_error(libc::EEXIST));
        }
        ensure_upper_dir(self, &parent_rel)?;
        let rel = join_rel(&parent_rel, name);
        let payload = Self::create_meta(&rel, None, uid, gid);
        self.publish_entry(&rel, &payload, false, |upper| {
            symlink_at(upper, &rel, target)
        })?;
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
        let parent_rel = self.live_inode(parent)?.rel.clone();
        if self.exists_merged(&parent_rel, name)? {
            return Err(io::Error::from_raw_os_error(libc::EEXIST));
        }
        ensure_upper_dir(self, &parent_rel)?;
        let rel = join_rel(&parent_rel, name);
        let requested = (mode & !umask) & 0o7777;
        let host = (fmt & libc::S_IFMT) | host_mode(requested, false);
        let payload = Self::create_meta(
            &rel,
            (requested != host & 0o7777).then_some(requested),
            uid,
            gid,
        );
        self.publish_entry(&rel, &payload, false, |upper| {
            mknod_at(upper, &rel, host, rdev)?;
            if let Err(e) = chmod_at(upper, &rel, host) {
                log_cleanup(unlink_at(upper, &rel, 0));
                return Err(e);
            }
            Ok(())
        })?;
        self.lookup(parent, name)
    }

    fn saved_attributes(&self, rel: &[u8]) -> io::Result<Override> {
        let mut saved = Override::default();
        if let Some(ov) = self.overrides.get(rel)? {
            saved.uid = ov.uid;
            saved.gid = ov.gid;
            saved.mode = ov.mode;
        }
        Ok(saved)
    }

    fn detach_inode(&mut self, rel: &[u8], saved: Override) {
        if let Some(id) = self.by_path.remove(rel) {
            if let Some(ino) = self.inodes.get_mut(&id) {
                ino.deleted = true;
                ino.in_upper = false;
                ino.in_lower = false;
                ino.saved = Some((saved, ino_for_path(rel) ^ 0x9e37_79b9_7f4a_7c15 ^ id));
            }
        }
    }

    fn unlink(&mut self, parent: u64, name: &[u8]) -> io::Result<()> {
        if is_internal_name(name) {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
        let parent_rel = self.live_inode(parent)?.rel.clone();
        let rel = join_rel(&parent_rel, name);
        let up = stat_at(&self.upper, &rel).ok();
        let low = self.visible_lower(&parent_rel, name)?;
        if let Some(st) = up.as_ref().or(low.as_ref()) {
            if st.st_mode & libc::S_IFMT == libc::S_IFDIR {
                return Err(eisdir());
            }
        }
        if up.is_none() && low.is_none() {
            return Err(enoent());
        }
        let saved = self.saved_attributes(&rel)?;
        if low.is_some() {
            ensure_upper_dir(self, &parent_rel)?;
        }
        self.with_meta(&wal_delete(&rel), |upper| {
            with_whiteout(upper, &parent_rel, name, low.is_some(), || {
                if up.is_some() {
                    unlink_at(upper, &rel, 0)?;
                }
                Ok(())
            })
        })?;
        self.detach_inode(&rel, saved);
        Ok(())
    }

    fn merged_dir_has_visible_entries(&self, rel: &[u8]) -> io::Result<bool> {
        if let Some(entries) = open_dir_stream(&self.upper, rel)? {
            if entries.iter().any(|(name, _)| !is_internal_name(name)) {
                return Ok(true);
            }
        }
        if let Some((lower_rel, _)) = self.merged_dir_lower(rel, self.is_opaque(rel))? {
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
        let parent_rel = self.live_inode(parent)?.rel.clone();
        let rel = join_rel(&parent_rel, name);
        let up = stat_at(&self.upper, &rel).ok();
        let low = self.visible_lower(&parent_rel, name)?;
        if up.is_none() && low.is_none() {
            return Err(enoent());
        }
        if up
            .or(low)
            .is_some_and(|st| st.st_mode & libc::S_IFMT != libc::S_IFDIR)
        {
            return Err(enotdir());
        }
        if self.merged_dir_has_visible_entries(&rel)? {
            return Err(io::Error::from_raw_os_error(libc::ENOTEMPTY));
        }
        let saved = self.saved_attributes(&rel)?;
        if low.is_some() {
            ensure_upper_dir(self, &parent_rel)?;
        }
        self.with_meta(&wal_delete(&rel), |upper| {
            with_whiteout(upper, &parent_rel, name, low.is_some(), || {
                if up.is_some() {
                    remove_tree(upper, &rel)?;
                }
                Ok(())
            })
        })?;
        self.detach_inode(&rel, saved);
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
        let old_parent = self.live_inode(olddir)?.rel.clone();
        let new_parent = self.live_inode(newdir)?.rel.clone();
        if is_internal_name(oldname) || is_internal_name(newname) {
            return Err(enoent());
        }
        if flags & !libc::RENAME_NOREPLACE != 0 {
            return Err(einval());
        }
        let old_rel = join_rel(&old_parent, oldname);
        let new_rel = join_rel(&new_parent, newname);
        let old_up = stat_at(&self.upper, &old_rel).ok();
        let old_low = self.visible_lower(&old_parent, oldname)?;
        let source = old_up.or(old_low).ok_or_else(enoent)?;
        let old_is_dir = source.st_mode & libc::S_IFMT == libc::S_IFDIR;
        let new_up = stat_at(&self.upper, &new_rel).ok();
        let new_low = self.visible_lower(&new_parent, newname)?;
        if let Some(dst) = new_up.or(new_low) {
            if flags & libc::RENAME_NOREPLACE != 0 {
                return Err(io::Error::from_raw_os_error(libc::EEXIST));
            }
            if old_rel == new_rel {
                return Ok(());
            }
            if old_is_dir != (dst.st_mode & libc::S_IFMT == libc::S_IFDIR) {
                return Err(if old_is_dir { enotdir() } else { eisdir() });
            }
            if old_is_dir && self.merged_dir_has_visible_entries(&new_rel)? {
                return Err(io::Error::from_raw_os_error(libc::ENOTEMPTY));
            }
        }
        if old_is_dir && new_rel.starts_with(&[old_rel.as_slice(), b"/"].concat()) {
            return Err(einval());
        }
        let replaced = if self.by_path.contains_key(&new_rel) {
            Some(self.saved_attributes(&new_rel)?)
        } else {
            None
        };
        if !old_is_dir && old_up.is_none() {
            if let Some(id) = self.by_path.get(&old_rel).copied() {
                self.ensure_upper(id, false)?;
            } else {
                self.ensure_upper_for_rel(&old_rel)?;
            }
        }
        // An opaque directory must still whiteout its old name, but it
        // does not inherit a redirect to the directory it replaced.
        let opaque = old_is_dir && self.is_opaque(&old_rel);
        let redirect = if old_is_dir {
            // A second move carries the first origin even when old_low
            // is absent or masked by the old parent.
            self.merged_dir_lower(&old_rel, opaque)?
                .map(|(path, _)| path)
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let lower_only = old_is_dir && old_up.is_none();
        let shown = source.st_mode & 0o7777;
        let dir_host = host_mode(shown, true);
        let mode = if lower_only && shown != dir_host & 0o7777 {
            shown
        } else {
            u32::MAX
        };
        let dst_whiteout = self
            .has_whiteout(&new_parent, newname)
            .then(|| join_rel(&new_parent, &[WH_PREFIX, newname].concat()));
        let covered =
            if redirect.is_empty() && dst_whiteout.is_some() && !self.is_opaque(&new_parent) {
                self.lower_stat(&join_rel(&self.lower_path(&new_parent)?, newname))?
                    .is_some()
            } else {
                new_low.is_some()
            };
        let need_opaque = old_is_dir && !opaque && redirect.is_empty() && covered;
        let moved_lower = !redirect.is_empty() || (!old_is_dir && covered);
        ensure_upper_dir(self, &new_parent)?;
        if old_low.is_some() {
            ensure_upper_dir(self, &old_parent)?;
        }
        let mut payload = vec![WAL_MOVE];
        put_bytes(&mut payload, &old_rel);
        put_bytes(&mut payload, &new_rel);
        put_bytes(&mut payload, &redirect);
        put_u32(&mut payload, mode);
        self.with_meta(&payload, |upper| {
            with_whiteout(upper, &old_parent, oldname, old_low.is_some(), || {
                // Stage marker-only destinations and the destination whiteout.
                // No fallible marker operation may follow publication.
                let dst_dir = (old_is_dir && new_up.is_some()).then_some(new_rel.as_slice());
                with_staged_entry(upper, dst_whiteout.as_deref(), false, || {
                    with_staged_entry(upper, dst_dir, true, || {
                        if lower_only {
                            // Already protected by the filter lock. The new
                            // directory is the entire redirect, with no copy.
                            return make_upper_dir(upper, &new_rel, dir_host);
                        }
                        if need_opaque {
                            mark_opaque(upper, &old_rel)?;
                        }
                        let result = rename_at(upper, &old_rel, &new_rel, flags);
                        if result.is_err() && need_opaque {
                            log_cleanup(unlink_at(upper, &join_rel(&old_rel, OPAQUE_NAME), 0));
                        }
                        result
                    })
                })
            })
        })?;
        if let Some(saved) = replaced {
            self.detach_inode(&new_rel, saved);
        }
        // Resolve layer flags from the committed move without another
        // fallible metadata read after publication. A redirect keeps the
        // source lower. Clearing a destination whiteout can expose a lower.
        if let Some(ino) = self
            .by_path
            .get(&old_rel)
            .copied()
            .and_then(|id| self.inodes.get_mut(&id))
        {
            ino.in_upper = true;
            ino.in_lower = moved_lower;
            ino.opaque = opaque || need_opaque;
        }
        self.move_inode_path(&old_rel, &new_rel, old_is_dir);
        Ok(())
    }

    fn move_inode_path(&mut self, old_rel: &[u8], new_rel: &[u8], is_dir: bool) {
        if let Some(id) = self.by_path.remove(old_rel) {
            self.by_path.insert(new_rel.to_vec(), id);
            if let Some(ino) = self.inodes.get_mut(&id) {
                ino.rel = new_rel.to_vec();
            }
        }
        if !is_dir {
            return;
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
    }

    fn link(&mut self, inode: u64, newparent: u64, newname: &[u8]) -> io::Result<Entry> {
        if is_internal_name(newname) {
            return Err(enoent());
        }
        let ino = self.live_inode(inode)?.clone();
        if ino.kind == libc::S_IFDIR {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
        let new_parent = self.live_inode(newparent)?.rel.clone();
        if !ino.in_upper {
            self.ensure_upper(inode, false)?;
        }
        if self.exists_merged(&new_parent, newname)? {
            return Err(io::Error::from_raw_os_error(libc::EEXIST));
        }
        ensure_upper_dir(self, &new_parent)?;
        let new_rel = join_rel(&new_parent, newname);
        let mut payload = vec![WAL_LINK];
        put_bytes(&mut payload, &ino.rel);
        put_bytes(&mut payload, &new_rel);
        self.publish_entry(&new_rel, &payload, false, |upper| {
            link_at(upper, &ino.rel, upper, &new_rel)
        })?;
        self.lookup(newparent, newname)
    }

    fn readlink(&mut self, inode: u64) -> io::Result<Vec<u8>> {
        let ino = self.live_inode(inode)?.clone();
        if ino.in_upper {
            if let Ok(v) = readlink_at(&self.upper, &ino.rel) {
                return Ok(v);
            }
        }
        let lower_rel = self.lower_path(&ino.rel)?;
        readlink_at(&self.lower, &lower_rel)
    }

    fn opendir(&mut self, inode: u64) -> io::Result<u64> {
        let ino = self.live_inode(inode)?.clone();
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
        if ino.in_lower && !ino.opaque {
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

fn mark_opaque(upper: &File, rel: &[u8]) -> io::Result<()> {
    let p = join_rel(rel, OPAQUE_NAME);
    match open_in_root(
        upper,
        &p,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        Some(0o660),
    ) {
        Ok(_) => Ok(()),
        Err(e) if err_is(&e, libc::EEXIST) => Ok(()),
        Err(e) => Err(e),
    }
}

fn remove_whiteout(upper: &File, parent_rel: &[u8], name: &[u8]) -> io::Result<()> {
    let mut wh = Vec::with_capacity(WH_PREFIX.len() + name.len());
    wh.extend_from_slice(WH_PREFIX);
    wh.extend_from_slice(name);
    let rel = join_rel(parent_rel, &wh);
    match unlink_at(upper, &rel, 0) {
        Ok(()) => Ok(()),
        Err(e) if err_is(&e, libc::ENOENT) => Ok(()),
        Err(e) => Err(e),
    }
}

// The host cannot replace a directory containing even one internal
// marker. Preserve it under a reserved sibling until publication succeeds.
fn with_staged_entry(
    upper: &File,
    path: Option<&[u8]>,
    directory: bool,
    op: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let Some(path) = path else { return op() };
    if !directory && stat_at(upper, path)?.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(einval());
    }
    let (backup, ()) = reserve_temp(path, |tmp| {
        rename_at(upper, path, tmp, libc::RENAME_NOREPLACE)
    })?;
    if let Err(e) = op() {
        log_cleanup(rename_at(upper, &backup, path, libc::RENAME_NOREPLACE));
        return Err(e);
    }
    // The new name is already visible. A cleanup failure leaves only a
    // reserved entry and must not roll back the corresponding WAL frame.
    let cleanup = if directory {
        remove_tree(upper, &backup)
    } else {
        unlink_at(upper, &backup, 0)
    };
    if let Err(e) = cleanup {
        warn!("overlay staged marker cleanup failed: {e}");
    }
    Ok(())
}

fn with_whiteout(
    upper: &File,
    parent_rel: &[u8],
    name: &[u8],
    hide_lower: bool,
    op: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    if !hide_lower {
        return op();
    }
    let mut wh = Vec::with_capacity(WH_PREFIX.len() + name.len());
    wh.extend_from_slice(WH_PREFIX);
    wh.extend_from_slice(name);
    let rel = join_rel(parent_rel, &wh);
    match open_in_root(
        upper,
        &rel,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        Some(0o660),
    ) {
        Ok(_) => {
            let result = op();
            if result.is_err() {
                log_cleanup(unlink_at(upper, &rel, 0));
            }
            result
        }
        Err(e) if err_is(&e, libc::EEXIST) => op(),
        Err(e) => Err(e),
    }
}

fn make_upper_dir(upper: &File, rel: &[u8], host: u32) -> io::Result<()> {
    mkdir_at(upper, rel, 0o770)?;
    if let Err(e) = chmod_at(upper, rel, host) {
        log_cleanup(unlink_at(upper, rel, libc::AT_REMOVEDIR));
        return Err(e);
    }
    Ok(())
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
        match stat_at(&ov.upper, &cur) {
            Ok(st) if st.st_mode & libc::S_IFMT == libc::S_IFDIR => continue,
            Ok(_) => return Err(enotdir()),
            Err(e) if err_is(&e, libc::ENOENT) => {}
            Err(e) => return Err(e),
        }
        let lower_cur = ov.lower_path(&cur)?;
        let shown = stat_at(&ov.lower, &lower_cur)
            .ok()
            .filter(|st| st.st_mode & libc::S_IFMT == libc::S_IFDIR)
            .map(|st| st.st_mode as u32 & 0o7777)
            .unwrap_or(0o770);
        let host = host_mode(shown, true);
        // Scaffolding for whiteouts must remain possible at both limits.
        // A non-opaque merged directory inherits the immutable lower mode.
        ov.check_meta()?;
        make_upper_dir(&ov.upper, &cur, host)?;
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

fn log_cleanup(result: io::Result<()>) {
    if let Err(e) = result {
        error!("overlay namespace rollback failed: {e}");
    }
}

// Reserve with O_EXCL or RENAME_NOREPLACE. A stale sibling from a
// crashed process must neither block this name nor be overwritten.
fn reserve_temp<T>(
    rel: &[u8],
    mut reserve: impl FnMut(&[u8]) -> io::Result<T>,
) -> io::Result<(Vec<u8>, T)> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let (parent, name) = split_rel(rel).unwrap_or((&[], rel));
    let mut out = parent.to_vec();
    if !out.is_empty() {
        out.push(b'/');
    }
    out.extend_from_slice(TMP_PREFIX);
    let stem = out.len();
    for _ in 0..64 {
        let seq = NEXT.fetch_add(1, Ordering::Relaxed);
        out.truncate(stem);
        out.extend_from_slice(
            format!("{}-{}-{seq}", std::process::id(), ino_for_path(name)).as_bytes(),
        );
        match reserve(&out) {
            Ok(value) => return Ok((out, value)),
            Err(e) if err_is(&e, libc::EEXIST) => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::from_raw_os_error(libc::EEXIST))
}

fn copy_fd(src: &File, dst: &File, mut remaining: u64) -> io::Result<()> {
    while remaining != 0 {
        let n = unsafe {
            libc::syscall(
                libc::SYS_copy_file_range,
                src.as_raw_fd(),
                std::ptr::null_mut::<u64>(),
                dst.as_raw_fd(),
                std::ptr::null_mut::<u64>(),
                remaining.min(1 << 20) as usize,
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
                return copy_fd_fallback(src, dst, remaining);
            }
            if e.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(e);
        }
        if n == 0 {
            return Ok(());
        }
        remaining -= n as u64;
        #[cfg(test)]
        tests::charge_copy(n as u64);
    }
    Ok(())
}

/// Copy the remaining bytes with plain read/write (no pread64/pwrite64), so
/// the virtio-fs thread seccomp allow-list needs no extra positional-I/O
/// syscalls. Both fds are opened at offset 0 and copy_file_range either
/// copied nothing (the fallback triggers on its first call) or advanced both
/// offsets together before failing.
fn copy_fd_fallback(src: &File, mut dst: &File, remaining: u64) -> io::Result<()> {
    let mut src = src.take(remaining);
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = match src.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        dst.write_all(&buf[..n])?;
        #[cfg(test)]
        tests::charge_copy(n as u64);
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

// Each successive table advances the previous remainder by one zero
// byte. Slicing by eight keeps the on-disk IEEE CRC unchanged while
// avoiding a byte-at-a-time dependency chain on large snapshots.
const fn crc32_slices() -> [[u32; 256]; 8] {
    let mut tables = [[0; 256]; 8];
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

fn crc32_ieee(data: &[u8]) -> u32 {
    let t = &CRC32_TABLES;
    let mut crc = u32::MAX;
    let mut words = data.chunks_exact(8);
    for word in &mut words {
        let lo = crc ^ u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
        crc = t[7][lo as u8 as usize]
            ^ t[6][(lo >> 8) as u8 as usize]
            ^ t[5][(lo >> 16) as u8 as usize]
            ^ t[4][(lo >> 24) as usize]
            ^ t[3][word[4] as usize]
            ^ t[2][word[5] as usize]
            ^ t[1][word[6] as usize]
            ^ t[0][word[7] as usize];
    }
    for &b in words.remainder() {
        crc = t[0][(crc as u8 ^ b) as usize] ^ (crc >> 8);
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
) -> io::Result<(Option<u32>, Option<u32>, Option<u32>)> {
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
    Ok((uid, gid, mode))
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
        if count == 0 || count > buf.len().saturating_sub(*off) / 9 {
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
        if count == 0 || count > buf.len().saturating_sub(*off) / 5 {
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
    if ov.mode.is_none() && ov.uid.is_none() && ov.gid.is_none() {
        return Vec::new();
    }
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

#[cfg(test)]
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
                if let Err(e) = ov.finish_meta() {
                    error!("overlay metadata sync on destroy failed: {e}");
                }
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

    fn revoke_agent_state(&self) -> io::Result<()> {
        self.overlay_active.store(false, Ordering::Release);
        self.volume_root_ino.store(0, Ordering::Release);
        let inner = self.inner.revoke_agent_state();
        let mut st = self
            .state
            .lock()
            .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
        st.volume_root = None;
        // Detach even on error. A failed sync must never leave the outgoing
        // handles reachable, or allow the caller to acknowledge this switch.
        if let Some(ov) = st.overlay.take() {
            ov.finish_meta()?;
        }
        inner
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
        ov.verify_prepared_meta(volume_dir)?;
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
            if handle.is_some_and(|h| !Self::is_overlay_handle(h)) {
                return Err(io::Error::from_raw_os_error(libc::EBADF));
            }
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
            if handle.is_some_and(|h| !Self::is_overlay_handle(h)) {
                return Err(io::Error::from_raw_os_error(libc::EBADF));
            }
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
                let OHandle::File {
                    file,
                    inode: h_inode,
                    ..
                } = ov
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
                let OHandle::File {
                    file,
                    inode: h_inode,
                    ..
                } = ov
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
            let (file, meta, health) = {
                let st = self
                    .state
                    .lock()
                    .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
                let ov = st
                    .overlay
                    .as_ref()
                    .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))?;
                let h = Self::inner_handle(handle);
                let OHandle::File {
                    file,
                    inode: h_inode,
                    ..
                } = ov
                    .handles
                    .get(&h)
                    .ok_or_else(|| io::Error::from_raw_os_error(libc::EBADF))?
                else {
                    return Err(io::Error::from_raw_os_error(libc::EISDIR));
                };
                if *h_inode != inode {
                    return Err(io::Error::from_raw_os_error(libc::EBADF));
                }
                ov.check_meta()?;
                (
                    file.try_clone()?,
                    ov.meta.try_clone()?,
                    ov.overrides.health.clone(),
                )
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
            return health.sync(&meta);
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
            let OHandle::File {
                file,
                inode: h_inode,
                ..
            } = ov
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
            let OHandle::File {
                file,
                inode: h_inode,
                ..
            } = ov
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
            let OHandle::File {
                file: fi,
                inode: h_inode_in,
                ..
            } = ov
                .handles
                .get(&hi)
                .ok_or_else(|| io::Error::from_raw_os_error(libc::EBADF))?
            else {
                return Err(io::Error::from_raw_os_error(libc::EISDIR));
            };
            let OHandle::File {
                file: fo,
                inode: h_inode_out,
                ..
            } = ov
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
            return ov.sync_meta();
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
