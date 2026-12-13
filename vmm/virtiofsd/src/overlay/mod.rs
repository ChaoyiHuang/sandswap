// Copyright 2026 Sandswap. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! Writable SandFS root over a single, kernel-mounted read-only lower.
//! All data changes live under rootfs-upper. The guest sees virtual ownership,
//! atomic copy-up and private deletion markers without host privileges.

pub mod router;
pub mod vstat;

use crate::filesystem::{
    Context, DirEntry, DirectoryIterator, Entry, Extensions, FilterEntry, GetxattrReply,
    ListxattrReply, Name, OpenOptions, SetattrValid, SetxattrFlags, ZeroCopyReader, ZeroCopyWriter,
};
use crate::oslib;
use crate::overlay::vstat::{normalize_rel_path, VStatEntry, VStatStore};
use crate::passthrough::stat::{statx, StatExt};
use crate::passthrough::util::{ebadf, einval, reopen_fd_through_proc};
use crate::passthrough::CachePolicy;
use crate::read_dir::ReadDir;
use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::mem::MaybeUninit;
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

/// Bit 62 tags all overlay FUSE nodeids and handles so they can never collide
/// with `PassthroughFs` sequential IDs (which start at 2).
pub const OVL_INODE_BASE: u64 = 1u64 << 62;
// A late FORGET or RELEASE from an earlier export must never name a new
// object, even when the same VM is reassigned to the same volume.
static NEXT_ID: AtomicU64 = AtomicU64::new(OVL_INODE_BASE);
pub const OVL_HANDLE_BASE: u64 = OVL_INODE_BASE;
#[allow(deprecated)] // fetch_update also supports Rust before 1.99.
fn allocate_id() -> io::Result<u64> {
    NEXT_ID
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| {
            (id < (1 << 63) - 1).then_some(id + 1)
        })
        .map_err(|_| io::Error::from_raw_os_error(libc::EOVERFLOW))
}

/// Maximum resident inodes per overlay volume (mirrors `InodeStore::MAX_INODES`).
const MAX_OVL_INODES: usize = 65536;
/// Maximum open handles per overlay volume (mirrors `PassthroughFs::MAX_OPEN_HANDLES`).
const MAX_OVL_HANDLES: usize = 65536;

const WHITEOUT_PREFIX: &[u8] = b".wh.";
const OPAQUE_MARKER: &str = ".wh..wh..opq";
const OPAQUE_MARKER_BYTES: &[u8] = b".wh..wh..opq";
const INTERNAL_PREFIX: &[u8] = b".sandswap.";
const EMPTY_CSTR: &[u8] = b"\0";

const SYNTHETIC_DEV: libc::dev_t = 0x5353_0001; // stable virtual st_dev across all layers

#[inline]
pub fn is_overlay_inode(ino: u64) -> bool {
    ino >= OVL_INODE_BASE
}

#[inline]
pub fn is_overlay_handle(handle: u64) -> bool {
    handle >= OVL_HANDLE_BASE
}

/// Configuration for activating an `OverlayFsBackend` on a `vm.set-fs` generation.
#[derive(Clone, Debug)]
pub struct OverlayConfig {
    pub volume_dir: String,
    /// Cache policy inherited from the parent virtio-fs device.
    pub cache_policy: CachePolicy,
    /// Entry/attr cache timeouts for in-volume entries (alias root always uses 0).
    pub entry_timeout: Duration,
    pub attr_timeout: Duration,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
enum HostInodeKey {
    Upper { dev: u64, ino: u64 },
    Lower { dev: u64, ino: u64 },
}

#[derive(Clone, Debug)]
enum InodeOrigin {
    /// Regular file, symlink, FIFO, or socket residing in `upper/`.
    UpperFile {
        rel_path: String,
    },
    LowerFile {
        rel_path: String,
    },
    /// A directory can retain its original lower path across rename.
    MergedDir {
        /// Logical relative path inside the overlay (`""` for volume root).
        rel_path: String,
        /// Whether this directory currently exists in `upper/`.
        in_upper: bool,
        /// Set for a directory with no visible lower children.
        opaque: bool,
        /// Relative path to consult in lower layers (equals `rel_path` unless renamed via redirect).
        lower_path: String,
    },
}

struct InodeState {
    origin: InodeOrigin,
    /// Current logical relative path (`None` once unlinked).
    logical_path: Option<String>,
    /// Pinned `O_PATH` descriptor for backing object (for files/symlinks/fifos, or upper/top-lower dir).
    path_fd: Option<File>,
    /// Backing host key currently indexed in `InodeTable`.
    host_key: Option<HostInodeKey>,
    /// Parent FUSE nodeid (used for `..` in readdir).
    parent_ino: u64,
}

struct OverlayInode {
    ino: u64,
    /// Guest-visible `st_ino` (stable across copy-up and consistent with `readdir`'s `d_ino`).
    st_ino: u64,
    file_type: u32,
    refcount: AtomicU64,
    /// Serializes copy-up for this inode so concurrent writers never race.
    copy_up_mu: Mutex<()>,
    state: RwLock<InodeState>,
}

struct InodeTableInner {
    by_ino: HashMap<u64, Arc<OverlayInode>>,
    by_path: HashMap<String, u64>,
    by_host_key: HashMap<HostInodeKey, u64>,
}

#[derive(Clone)]
struct DirSnapshotEntry {
    ino: u64,
    offset: u64,
    type_: u32,
    name: CString,
}

/// Directory iterator yielded by `OverlayFsBackend::readdir`.
pub struct OverlayDirIter {
    entries: Arc<Vec<DirSnapshotEntry>>,
    pos: usize,
}

impl OverlayDirIter {
    pub fn empty() -> Self {
        OverlayDirIter {
            entries: Arc::new(Vec::new()),
            pos: 0,
        }
    }
}

impl DirectoryIterator for OverlayDirIter {
    fn next(&'_ mut self) -> Option<DirEntry<'_>> {
        if self.pos >= self.entries.len() {
            return None;
        }
        let e = &self.entries[self.pos];
        self.pos += 1;
        Some(DirEntry {
            ino: e.ino,
            offset: e.offset,
            type_: e.type_,
            name: e.name.as_c_str(),
        })
    }
}

enum HandleKind {
    File { file: RwLock<File>, flags: u32 },
    Dir { entries: Arc<Vec<DirSnapshotEntry>> },
}

struct OverlayHandle {
    #[allow(dead_code)]
    inode: u64,
    kind: HandleKind,
}

struct ResolvedChild {
    origin: InodeOrigin,
    file_type: u32,
    path_fd: File,
    host_st: StatExt,
    host_key: HostInodeKey,
    st_ino: u64,
    logical_path: String,
}

/// Native Rust CoW OverlayFS backend serving one active `overlay-rw` SandFS volume.
pub struct OverlayFsBackend {
    upper_dir: File,
    work_dir: File,
    lower_dir: File,
    volume: File,
    workspace: File,
    home: File,
    root_ino: u64,
    alias_ino: u64,
    alias_refs: AtomicU64,
    proc_self_fd: File,
    vstat: VStatStore,
    inodes: RwLock<InodeTableInner>,
    handles: RwLock<HashMap<u64, Arc<OverlayHandle>>>,
    work_seq: AtomicU64,
    cache_policy: CachePolicy,
    entry_timeout: Duration,
    attr_timeout: Duration,
    revoked: AtomicBool,
}

#[inline]
fn is_hidden_name(name: &[u8]) -> bool {
    name.starts_with(WHITEOUT_PREFIX)
        || name.starts_with(INTERNAL_PREFIX)
        || name == b".work"
        || name == b".sandswap-meta"
}

fn whiteout_name(name: &str) -> String {
    format!(".wh.{}", name)
}

fn join_rel(parent: &str, child: &str) -> String {
    let p = normalize_rel_path(parent);
    let c = normalize_rel_path(child);
    if p.is_empty() {
        c.to_string()
    } else if c.is_empty() {
        p.to_string()
    } else {
        format!("{}/{}", p, c)
    }
}

fn split_parent_base(rel: &str) -> (&str, &str) {
    let p = normalize_rel_path(rel);
    match p.rfind('/') {
        Some(idx) => (&p[..idx], &p[idx + 1..]),
        None => ("", p),
    }
}

/// Deterministic non-zero guest `st_ino` from layer tag (`0` = upper, `idx + 1` = lower)
/// and host inode number, matching both `readdir` (`d_ino`) and `lookup`/`getattr` (`st_ino`).
#[inline]
fn compute_st_ino(layer_tag: u64, host_ino: u64) -> u64 {
    // SplitMix64-inspired mixing so lower layers never collide with upper or root.
    let mut x = host_ino ^ layer_tag.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    // Keep strictly below OVL_INODE_BASE and >= 1024 to avoid reserved FUSE IDs.
    let masked = x & ((1u64 << 61) - 1);
    if masked < 1024 {
        masked + 1024
    } else {
        masked
    }
}

fn open_dir_nofollow(parent_fd: RawFd, path: &str) -> io::Result<File> {
    let c = CString::new(path).map_err(|_| einval())?;
    // SAFETY: valid fd and C string.
    let fd = unsafe {
        libc::openat(
            parent_fd,
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fresh fd from openat.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn volume_stat(file: &File) -> io::Result<libc::statvfs64> {
    let mut out = MaybeUninit::uninit();
    // SAFETY: fstatvfs64 initializes the output on success.
    if unsafe { libc::fstatvfs64(file.as_raw_fd(), out.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { out.assume_init() })
}

fn read_stamp(dir: &File) -> io::Result<String> {
    let file = open_child_raw(
        dir.as_raw_fd(),
        ".template",
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        0,
    )?;
    if !file.metadata()?.is_file() {
        return Err(einval());
    }
    let mut content = String::new();
    file.take(4097).read_to_string(&mut content)?;
    if content.len() > 4096 {
        return Err(einval());
    }
    Ok(content)
}

fn open_child_raw(
    dir_fd: RawFd,
    name: &str,
    flags: libc::c_int,
    mode: libc::mode_t,
) -> io::Result<File> {
    let c = CString::new(name).map_err(|_| einval())?;
    // SAFETY: valid dir_fd and NUL-terminated C string.
    let fd = unsafe { libc::openat(dir_fd, c.as_ptr(), flags | libc::O_CLOEXEC, mode) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fresh fd from openat.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Walk `rel` component-by-component beneath `root_fd`, applying `O_NOFOLLOW` at EVERY
/// component so symlinks can never escape the layer directory.
fn open_rel_at(root_fd: RawFd, rel: &str, final_flags: libc::c_int) -> io::Result<File> {
    let clean = normalize_rel_path(rel);
    if clean.is_empty() {
        return open_child_raw(root_fd, ".", final_flags, 0);
    }
    let parts: Vec<&str> = clean.split('/').filter(|c| !c.is_empty()).collect();
    if parts.is_empty() {
        return open_child_raw(root_fd, ".", final_flags, 0);
    }
    for &p in &parts {
        if p == "." || p == ".." {
            return Err(io::Error::from_raw_os_error(libc::ENOENT));
        }
    }

    let mut cur_file: Option<File> = None;
    for (i, comp) in parts.iter().enumerate() {
        let dir_fd = cur_file.as_ref().map_or(root_fd, |f| f.as_raw_fd());
        let is_last = i + 1 == parts.len();
        let flags = if is_last {
            final_flags | libc::O_NOFOLLOW
        } else {
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW
        };
        let next = open_child_raw(dir_fd, comp, flags, 0)?;
        cur_file = Some(next);
    }
    cur_file.ok_or_else(|| io::Error::from_raw_os_error(libc::ENOENT))
}

fn stat_child_at(dir_fd: RawFd, name: &str) -> io::Result<StatExt> {
    let c = CString::new(name).map_err(|_| einval())?;
    statx(&dir_fd, Some(c.as_c_str()))
}

fn child_exists_at(dir_fd: RawFd, name: &str) -> io::Result<bool> {
    match stat_child_at(dir_fd, name) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn mkdir_at(dir_fd: RawFd, name: &str, mode: libc::mode_t) -> io::Result<()> {
    let c = CString::new(name).map_err(|_| einval())?;
    // SAFETY: valid dir_fd and C string.
    let rc = unsafe { libc::mkdirat(dir_fd, c.as_ptr(), mode) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    // Best-effort enforce 0o2770 regardless of process umask so sandvmm and
    // sandprov share group write permissions cleanly.
    // SAFETY: valid dir_fd and C string.
    let _ = unsafe { libc::fchmodat(dir_fd, c.as_ptr(), mode, 0) };
    Ok(())
}

fn unlink_child_at(dir_fd: RawFd, name: &str, flags: libc::c_int) -> io::Result<()> {
    let c = CString::new(name).map_err(|_| einval())?;
    // SAFETY: valid dir_fd and C string.
    let rc = unsafe { libc::unlinkat(dir_fd, c.as_ptr(), flags) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn rename_child_at(
    old_dir_fd: RawFd,
    old_name: &str,
    new_dir_fd: RawFd,
    new_name: &str,
) -> io::Result<()> {
    let c_old = CString::new(old_name).map_err(|_| einval())?;
    let c_new = CString::new(new_name).map_err(|_| einval())?;
    // SAFETY: valid fds and C strings.
    let rc = unsafe { libc::renameat(old_dir_fd, c_old.as_ptr(), new_dir_fd, c_new.as_ptr()) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn create_whiteout_in(dir_fd: RawFd, name: &str) -> io::Result<()> {
    let wh = whiteout_name(name);
    let f = open_child_raw(
        dir_fd,
        &wh,
        libc::O_WRONLY | libc::O_CREAT | libc::O_NONBLOCK | libc::O_NOFOLLOW,
        0o660,
    )?;
    // SAFETY: valid fd.
    let _ = unsafe { libc::fchmod(f.as_raw_fd(), 0o660) };
    Ok(())
}

fn create_opaque_marker_in(dir_fd: RawFd) -> io::Result<()> {
    let f = open_child_raw(
        dir_fd,
        OPAQUE_MARKER,
        libc::O_WRONLY | libc::O_CREAT | libc::O_NONBLOCK | libc::O_NOFOLLOW,
        0o660,
    )?;
    // SAFETY: valid fd.
    let _ = unsafe { libc::fchmod(f.as_raw_fd(), 0o660) };
    Ok(())
}

fn remove_whiteout_in(dir_fd: RawFd, name: &str) -> io::Result<()> {
    match unlink_child_at(dir_fd, &whiteout_name(name), 0) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

// Remove only markers in an already verified empty directory. Never
// recursively remove a guest subtree if the emptiness check races a create.
fn remove_empty_upper_dir(parent: RawFd, name: &str) -> io::Result<()> {
    let fd = open_dir_nofollow(parent, name)?;
    for (child, _, _) in read_all_dirents(fd.as_raw_fd())? {
        if !child.as_bytes().starts_with(WHITEOUT_PREFIX) {
            return Err(io::Error::from_raw_os_error(libc::ENOTEMPTY));
        }
        unlink_child_at(fd.as_raw_fd(), &child, 0)?;
    }
    unlink_child_at(parent, name, libc::AT_REMOVEDIR)
}

/// Copy bytes from `src` to `dst` using `copy_file_range` with `read`/`write` fallback.
/// Never calls `pread64`/`pwrite64`.
fn copy_file_contents(src: &mut File, dst: &mut File) -> io::Result<u64> {
    let mut total: u64 = 0;

    loop {
        // Use raw SYS_copy_file_range instead of libc::copy_file_range: under
        // `+crt-static` static-PIE glibc builds, `libc::copy_file_range` resolves
        // via a weak GOT entry that can be NULL (segfault at ip=0).
        // SAFETY: both fds are open and offsets are NULL (uses file offsets).
        let n = unsafe {
            libc::syscall(
                libc::SYS_copy_file_range,
                src.as_raw_fd(),
                std::ptr::null_mut::<libc::loff_t>(),
                dst.as_raw_fd(),
                std::ptr::null_mut::<libc::loff_t>(),
                1024usize * 1024,
                0 as libc::c_uint,
            )
        };
        if n > 0 {
            total += n as u64;
            continue;
        } else if n == 0 {
            return Ok(total);
        } else {
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::EXDEV)
                | Some(libc::ENOSYS)
                | Some(libc::EINVAL)
                | Some(libc::EOPNOTSUPP) => break,
                _ => return Err(err),
            }
        }
    }

    let mut buf = [0u8; 65536];
    loop {
        let n = match src.read(&mut buf) {
            Ok(0) => return Ok(total),
            Ok(n) => n,
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        dst.write_all(&buf[..n])?;
        total += n as u64;
    }
}

/// Present template group read and execute grants to guest users.
/// Non-root guest users such as _apt
/// can traverse and read binaries/libraries even when host files are `0640`/`0750`.
#[inline]
fn lower_permissions(host_mode: u32) -> u32 {
    let perm = host_mode & 0o7777;
    let group_bits = (perm & 0o050) >> 3;
    perm | group_bits
}

fn read_all_dirents(dir_fd: RawFd) -> io::Result<Vec<(String, u64, u32)>> {
    read_dirents_bounded(dir_fd, usize::MAX)
}

fn read_dirents_bounded(dir_fd: RawFd, limit: usize) -> io::Result<Vec<(String, u64, u32)>> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 16384];
    let mut offset: libc::off64_t = 0;

    loop {
        let mut rd = ReadDir::new(&dir_fd, offset, buf.as_mut_slice())?;
        let mut count = 0usize;
        while let Some(de) = rd.next() {
            count += 1;
            offset = de.offset as libc::off64_t;
            let bytes = de.name.to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            let name = match de.name.to_str() {
                Ok(s) => s.to_string(),
                Err(_) => continue,
            };
            let dtype = if de.type_ == libc::DT_UNKNOWN as u32 {
                stat_child_at(dir_fd, &name)
                    .map(|s| mode_to_dtype(s.st.st_mode))
                    .unwrap_or(libc::DT_REG as u32)
            } else {
                de.type_
            };
            if out.len() >= limit {
                return Err(io::Error::from_raw_os_error(libc::EOVERFLOW));
            }
            out.push((name, de.ino, dtype));
        }
        if count == 0 {
            break;
        }
    }
    Ok(out)
}

#[inline]
fn mode_to_dtype(mode: u32) -> u32 {
    match mode & libc::S_IFMT {
        libc::S_IFDIR => libc::DT_DIR as u32,
        libc::S_IFREG => libc::DT_REG as u32,
        libc::S_IFLNK => libc::DT_LNK as u32,
        libc::S_IFIFO => libc::DT_FIFO as u32,
        libc::S_IFSOCK => libc::DT_SOCK as u32,
        libc::S_IFCHR => libc::DT_CHR as u32,
        libc::S_IFBLK => libc::DT_BLK as u32,
        _ => libc::DT_UNKNOWN as u32,
    }
}

fn mode_perm_to_host_mode(file_type: u32) -> libc::mode_t {
    if file_type == libc::S_IFDIR {
        0o2770
    } else {
        0o660
    }
}

impl OverlayFsBackend {
    pub fn new(cfg: OverlayConfig) -> io::Result<Self> {
        Self::open_volume(cfg, true)
    }

    fn open_volume(cfg: OverlayConfig, verify_mount: bool) -> io::Result<Self> {
        if !cfg.volume_dir.starts_with('/') {
            return Err(einval());
        }
        let slash = open_dir_nofollow(libc::AT_FDCWD, "/")?;
        let volume = open_rel_at(
            slash.as_raw_fd(),
            &cfg.volume_dir,
            libc::O_RDONLY | libc::O_DIRECTORY,
        )?;
        let lower = open_dir_nofollow(volume.as_raw_fd(), "rootfs")?;
        if verify_mount {
            let mut fs = MaybeUninit::<libc::statfs64>::uninit();
            // SAFETY: valid directory and output buffer.
            if unsafe { libc::fstatfs64(lower.as_raw_fd(), fs.as_mut_ptr()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            if unsafe { fs.assume_init() }.f_type as u64 != 0x794c7630
                || volume_stat(&lower)?.f_flag & libc::ST_RDONLY as libc::c_ulong == 0
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "expected read-only OverlayFS lower",
                ));
            }
        }
        let upper_dir = open_dir_nofollow(volume.as_raw_fd(), "rootfs-upper")?;
        let work_dir = open_dir_nofollow(upper_dir.as_raw_fd(), ".work")?;
        let meta_dir = open_dir_nofollow(upper_dir.as_raw_fd(), ".sandswap-meta")?;
        let marker = read_stamp(&volume)?;
        if marker.is_empty()
            || marker.len() > 256
            || marker.trim() != marker
            || marker.contains('/')
            || marker.contains("..")
            || read_stamp(&meta_dir)? != format!("v1\n{}", marker)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "overlay-rw template mismatch",
            ));
        }
        let workspace = open_dir_nofollow(volume.as_raw_fd(), "workspace")?;
        let home = open_dir_nofollow(volume.as_raw_fd(), "home")?;
        let vstat = VStatStore::open(meta_dir)?;
        // The control plane has released the previous writer. Clean only
        // recognized staging files, with no recursive walk or symlink follow.
        let work = work_dir.as_raw_fd();
        for (name, _, kind) in read_dirents_bounded(work, 1024)? {
            if name.starts_with("cu_") && kind != libc::DT_DIR as u32 {
                unlink_child_at(work, &name, 0)?;
            } else if name.starts_with("dir_") && kind == libc::DT_DIR as u32 {
                let staged = open_dir_nofollow(work, &name)?;
                if child_exists_at(staged.as_raw_fd(), OPAQUE_MARKER)? {
                    unlink_child_at(staged.as_raw_fd(), OPAQUE_MARKER, 0)?;
                }
                unlink_child_at(work, &name, libc::AT_REMOVEDIR)?;
            } else {
                return Err(einval());
            }
        }

        let proc_self_fd = open_child_raw(
            libc::AT_FDCWD,
            "/proc/self/fd",
            libc::O_PATH | libc::O_DIRECTORY,
            0,
        )?;

        Ok(OverlayFsBackend {
            upper_dir,
            work_dir,
            lower_dir: lower,
            volume,
            workspace,
            home,
            root_ino: allocate_id()?,
            alias_ino: allocate_id()?,
            alias_refs: AtomicU64::new(0),
            proc_self_fd,
            vstat,
            inodes: RwLock::new(InodeTableInner {
                by_ino: HashMap::new(),
                by_path: HashMap::new(),
                by_host_key: HashMap::new(),
            }),
            handles: RwLock::new(HashMap::new()),
            work_seq: AtomicU64::new(1),
            cache_policy: cfg.cache_policy,
            entry_timeout: cfg.entry_timeout,
            attr_timeout: cfg.attr_timeout,
            revoked: AtomicBool::new(false),
        })
    }

    /// The alias has no host directory inode in the passthrough table.
    /// Only the two pinned writable children can enter that table.
    fn alias_attr(&self) -> io::Result<libc::stat64> {
        let mut attr = statx(&self.volume, None)?.st;
        attr.st_uid = 0;
        attr.st_gid = 0;
        attr.st_mode = libc::S_IFDIR | 0o755;
        attr.st_ino = self.alias_ino;
        Ok(attr)
    }

    fn lookup_alias(&self, info: Option<FilterEntry>) -> io::Result<Entry> {
        let (_, pin, _) = info.ok_or_else(ebadf)?;
        let pinned = statx(pin.as_ref(), None)?.st;
        let vol = statx(&self.volume, None)?.st;
        if (vol.st_ino, vol.st_dev) != (pinned.st_ino, pinned.st_dev)
            || self.revoked.load(Ordering::Acquire)
        {
            return Err(io::Error::from_raw_os_error(libc::ESTALE));
        }
        let attr = self.alias_attr()?;
        self.alias_refs.fetch_add(1, Ordering::Relaxed);
        Ok(Entry {
            inode: self.alias_ino,
            generation: 0,
            attr,
            attr_flags: 0,
            attr_timeout: Duration::ZERO,
            entry_timeout: Duration::ZERO,
        })
    }

    pub fn lookup_root(&self, _f_info: Option<FilterEntry>) -> io::Result<Entry> {
        if self.revoked.load(Ordering::Acquire) {
            return Err(io::Error::from_raw_os_error(libc::ESTALE));
        }

        let upper_st = statx(&self.upper_dir, None)?;
        let root_opaque = child_exists_at(self.upper_dir.as_raw_fd(), OPAQUE_MARKER)?;
        let root_fd = open_child_raw(self.upper_dir.as_raw_fd(), ".", libc::O_PATH, 0)?;
        let host_key = HostInodeKey::Upper {
            dev: upper_st.st.st_dev,
            ino: upper_st.st.st_ino,
        };
        let root_st_ino = self.root_ino;

        {
            let mut tbl = self.inodes.write().unwrap();
            if let Some(existing) = tbl.by_ino.get(&self.root_ino) {
                existing.refcount.fetch_add(1, Ordering::Relaxed);
            } else {
                let inode = Arc::new(OverlayInode {
                    ino: self.root_ino,
                    st_ino: root_st_ino,
                    file_type: libc::S_IFDIR,
                    refcount: AtomicU64::new(1),
                    copy_up_mu: Mutex::new(()),
                    state: RwLock::new(InodeState {
                        origin: InodeOrigin::MergedDir {
                            rel_path: String::new(),
                            in_upper: true,
                            opaque: root_opaque,
                            lower_path: String::new(),
                        },
                        logical_path: Some(String::new()),
                        path_fd: Some(root_fd),
                        host_key: Some(host_key),
                        parent_ino: self.alias_ino,
                    }),
                });
                tbl.by_ino.insert(self.root_ino, inode);
                tbl.by_path.insert(String::new(), self.root_ino);
                tbl.by_host_key.insert(host_key, self.root_ino);
            }
        }

        let mut st = upper_st.st;
        self.apply_vstat_to_stat(&mut st, "", true, root_st_ino);

        Ok(Entry {
            inode: self.root_ino,
            generation: 0,
            attr: st,
            attr_flags: 0,
            // Root alias must NEVER be cached across vm.set-fs generations.
            attr_timeout: Duration::ZERO,
            entry_timeout: Duration::ZERO,
        })
    }

    /// Reuse tripwire counts: `(open_handles, unforgotten_inode_refs)`.
    pub fn agent_reference_count(&self) -> (u64, u64) {
        let handles = self.handles.read().unwrap().len() as u64;
        let inode_refs: u64 = self
            .inodes
            .read()
            .unwrap()
            .by_ino
            .values()
            .map(|d| d.refcount.load(Ordering::Relaxed))
            .sum();
        (
            handles,
            inode_refs + self.alias_refs.load(Ordering::Acquire),
        )
    }

    /// Revoke without doing shared storage I/O under the root filter lock.
    pub fn revoke_agent_state(&self) {
        self.revoked.store(true, Ordering::Release);
        self.alias_refs.store(0, Ordering::Release);
        {
            let mut tbl = self.inodes.write().unwrap();
            tbl.by_ino.clear();
            tbl.by_path.clear();
            tbl.by_host_key.clear();
        }
        {
            let mut handles = self.handles.write().unwrap();
            handles.clear();
        }
    }

    fn get_inode(&self, ino: u64) -> io::Result<Arc<OverlayInode>> {
        if self.revoked.load(Ordering::Acquire) {
            return Err(io::Error::from_raw_os_error(libc::ESTALE));
        }
        self.inodes
            .read()
            .unwrap()
            .by_ino
            .get(&ino)
            .cloned()
            .ok_or_else(ebadf)
    }

    fn get_handle(&self, inode: u64, fh: u64) -> io::Result<Arc<OverlayHandle>> {
        if self.revoked.load(Ordering::Acquire) {
            return Err(io::Error::from_raw_os_error(libc::ESTALE));
        }
        self.handles
            .read()
            .unwrap()
            .get(&fh)
            .filter(|h| h.inode == inode)
            .cloned()
            .ok_or_else(ebadf)
    }

    fn insert_handle(&self, handle_obj: OverlayHandle) -> io::Result<u64> {
        let mut handles = self.handles.write().unwrap();
        if self.revoked.load(Ordering::Acquire) {
            return Err(io::Error::from_raw_os_error(libc::ESTALE));
        }
        if handles.len() >= MAX_OVL_HANDLES {
            return Err(io::Error::from_raw_os_error(libc::EMFILE));
        }
        let fh = allocate_id()?;
        handles.insert(fh, Arc::new(handle_obj));
        Ok(fh)
    }

    fn open_options_for_file(&self) -> OpenOptions {
        let mut opts = OpenOptions::empty();
        match self.cache_policy {
            CachePolicy::Never | CachePolicy::None => {
                opts.insert(OpenOptions::DIRECT_IO);
            }
            CachePolicy::Always => {
                opts.insert(OpenOptions::KEEP_CACHE);
            }
            CachePolicy::Auto | CachePolicy::Metadata => {}
        }
        opts
    }

    /// Overlay guest-visible `VStat` onto a host `stat64` struct.
    fn apply_vstat_to_stat(
        &self,
        st: &mut libc::stat64,
        logical_path: &str,
        is_upper_backed: bool,
        st_ino: u64,
    ) {
        let ft = st.st_mode & libc::S_IFMT;
        st.st_dev = SYNTHETIC_DEV;
        st.st_ino = st_ino;

        // Default base ownership & permissions before VStat lookup.
        let mut uid: u32 = 0;
        let mut gid: u32 = 0;
        let mut perm: u32 = if ft == libc::S_IFLNK {
            0o777
        } else if is_upper_backed {
            if ft == libc::S_IFDIR {
                0o755
            } else {
                0o644
            }
        } else {
            lower_permissions(st.st_mode)
        };

        let mut rdev: Option<u32> = None;
        // Apply mutable per-instance `upper_meta` overrides (highest priority).
        if let Some(ue) = self.vstat.get_upper(logical_path) {
            if let Some(u) = ue.uid {
                uid = u;
            }
            if let Some(g) = ue.gid {
                gid = g;
            }
            if let Some(m) = ue.mode {
                perm = m & 0o7777;
            }
            if let Some(r) = ue.rdev {
                rdev = Some(r);
            }
        }

        st.st_uid = uid;
        st.st_gid = gid;
        st.st_mode = ft | (perm & 0o7777);
        if let Some(r) = rdev {
            st.st_rdev = r as libc::dev_t;
        }
    }

    /// Snapshot effective guest `(uid, gid, perm)` of a lower object prior to copy-up.
    fn effective_lower_vstat(&self, host_mode: u32) -> VStatEntry {
        VStatEntry {
            uid: Some(0),
            gid: Some(0),
            mode: Some(lower_permissions(host_mode)),
            ..Default::default()
        }
    }

    /// Ensure directory `rel_path` (and all its ancestors) exist in `upper/`, preserving
    /// their lower `VStat` ownership/mode. Returns an open `O_RDONLY | O_DIRECTORY` fd.
    fn mkdir_p_upper(&self, rel_path: &str, lower_hint: Option<&str>) -> io::Result<File> {
        let clean = normalize_rel_path(rel_path);
        if clean.is_empty() {
            return open_dir_nofollow(self.upper_dir.as_raw_fd(), ".");
        }
        let parts: Vec<&str> = clean.split('/').filter(|c| !c.is_empty()).collect();
        let lower_parts: Vec<&str> = lower_hint
            .map(|l| {
                normalize_rel_path(l)
                    .split('/')
                    .filter(|c| !c.is_empty())
                    .collect()
            })
            .unwrap_or_default();

        let mut cur_fd = open_dir_nofollow(self.upper_dir.as_raw_fd(), ".")?;
        let mut cur_logical = String::new();

        for (idx, comp) in parts.iter().enumerate() {
            cur_logical = join_rel(&cur_logical, comp);
            match open_dir_nofollow(cur_fd.as_raw_fd(), comp) {
                Ok(next) => {
                    cur_fd = next;
                }
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                    // Snapshot lower dir vstat before materializing so guest uid/gid/mode stay intact.
                    if self.vstat.get_upper(&cur_logical).is_none() {
                        let lpath = if lower_parts.len() == parts.len() {
                            lower_parts[..=idx].join("/")
                        } else {
                            cur_logical.clone()
                        };
                        if let Some(st) = self.lower_stat(&lpath)? {
                            let vs = self.effective_lower_vstat(st.st.st_mode);
                            self.vstat.set_upper(&cur_logical, vs)?;
                        }
                    }
                    match mkdir_at(cur_fd.as_raw_fd(), comp, 0o2770) {
                        Ok(()) => {}
                        Err(me) if me.raw_os_error() == Some(libc::EEXIST) => {}
                        Err(me) => return Err(me),
                    }
                    cur_fd = open_dir_nofollow(cur_fd.as_raw_fd(), comp)?;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(cur_fd)
    }

    fn lower_stat(&self, path: &str) -> io::Result<Option<StatExt>> {
        match open_rel_at(
            self.lower_dir.as_raw_fd(),
            path,
            libc::O_PATH | libc::O_NOFOLLOW,
        ) {
            Ok(f) => Ok(Some(statx(&f, None)?)),
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT) | Some(libc::ENOTDIR)) => {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    fn child_exists_in_lower(&self, parent: &InodeOrigin, name: &str) -> io::Result<bool> {
        match parent {
            InodeOrigin::MergedDir {
                opaque: false,
                lower_path,
                ..
            } => Ok(self.lower_stat(&join_rel(lower_path, name))?.is_some()),
            _ => Ok(false),
        }
    }

    fn existing_child(
        &self,
        parent: &InodeOrigin,
        name: &str,
    ) -> io::Result<Option<ResolvedChild>> {
        match self.resolve_child(parent, name) {
            Ok(child) => Ok(Some(child)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn resolve_child(&self, parent_origin: &InodeOrigin, name: &str) -> io::Result<ResolvedChild> {
        self.resolve_child_with_fd(parent_origin, None, name)
    }

    fn resolve_child_with_fd(
        &self,
        parent_origin: &InodeOrigin,
        parent_path_fd: Option<RawFd>,
        name: &str,
    ) -> io::Result<ResolvedChild> {
        let (parent_rel, parent_in_upper, parent_opaque, parent_lower_path) = match parent_origin {
            InodeOrigin::MergedDir {
                rel_path,
                in_upper,
                opaque,
                lower_path,
            } => (rel_path.as_str(), *in_upper, *opaque, lower_path.as_str()),
            _ => return Err(io::Error::from_raw_os_error(libc::ENOTDIR)),
        };

        let child_logical = join_rel(parent_rel, name);
        let child_default_lower = join_rel(parent_lower_path, name);
        let has_lower = !parent_opaque;

        // 1. Check upper layer first (if parent exists in upper).
        if parent_in_upper {
            let owned;
            let up_fd = if let Some(fd) = parent_path_fd {
                fd
            } else {
                owned = open_rel_at(
                    self.upper_dir.as_raw_fd(),
                    parent_rel,
                    libc::O_PATH | libc::O_DIRECTORY,
                )?;
                owned.as_raw_fd()
            };
            // A newly published upper wins over a lingering deletion marker.
            {
                match open_child_raw(up_fd, name, libc::O_PATH | libc::O_NOFOLLOW, 0) {
                    Ok(fd) => {
                        let st = statx(&fd, None)?;
                        let ft = st.st.st_mode & libc::S_IFMT;
                        let host_key = HostInodeKey::Upper {
                            dev: st.st.st_dev,
                            ino: st.st.st_ino,
                        };
                        let st_ino = compute_st_ino(0, st.st.st_ino);

                        if ft == libc::S_IFDIR {
                            // Check opaque marker & VStat redirect for merged directories.
                            let up_dir_fd = open_dir_nofollow(up_fd, name)?;
                            let has_opq_file =
                                child_exists_at(up_dir_fd.as_raw_fd(), OPAQUE_MARKER)?;
                            let vstat_entry = self.vstat.get_upper(&child_logical);
                            let redirect = vstat_entry.as_ref().and_then(|e| e.redirect.clone());
                            let is_opq =
                                has_opq_file || vstat_entry.as_ref().map_or(false, |e| e.opaque);

                            let (eff_lower_path, eff_opaque) = if let Some(path) = redirect {
                                (path, false)
                            } else {
                                let hidden = is_opq
                                    || !has_lower
                                    || !self.lower_stat(&child_default_lower)?.is_some_and(|s| {
                                        s.st.st_mode & libc::S_IFMT == libc::S_IFDIR
                                    });
                                (child_default_lower, hidden)
                            };

                            return Ok(ResolvedChild {
                                origin: InodeOrigin::MergedDir {
                                    rel_path: child_logical.clone(),
                                    in_upper: true,
                                    opaque: eff_opaque,
                                    lower_path: eff_lower_path,
                                },
                                file_type: ft,
                                path_fd: fd,
                                host_st: st,
                                host_key,
                                st_ino,
                                logical_path: child_logical,
                            });
                        } else {
                            return Ok(ResolvedChild {
                                origin: InodeOrigin::UpperFile {
                                    rel_path: child_logical.clone(),
                                },
                                file_type: ft,
                                path_fd: fd,
                                host_st: st,
                                host_key,
                                st_ino,
                                logical_path: child_logical,
                            });
                        }
                    }
                    Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                        if has_lower && child_exists_at(up_fd, &whiteout_name(name))? {
                            return Err(io::Error::from_raw_os_error(libc::ENOENT));
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
        }

        if !has_lower {
            return Err(io::Error::from_raw_os_error(libc::ENOENT));
        }
        // OCI whiteouts have already been resolved by template-tool.
        let fd = if let Some(fd) = parent_path_fd.filter(|_| !parent_in_upper) {
            open_child_raw(fd, name, libc::O_PATH | libc::O_NOFOLLOW, 0)?
        } else {
            open_rel_at(
                self.lower_dir.as_raw_fd(),
                &child_default_lower,
                libc::O_PATH | libc::O_NOFOLLOW,
            )?
        };
        let st = statx(&fd, None)?;
        let ft = st.st.st_mode & libc::S_IFMT;
        let origin = if ft == libc::S_IFDIR {
            InodeOrigin::MergedDir {
                rel_path: child_logical.clone(),
                in_upper: false,
                opaque: false,
                lower_path: child_default_lower,
            }
        } else {
            InodeOrigin::LowerFile {
                rel_path: child_default_lower,
            }
        };
        Ok(ResolvedChild {
            origin,
            file_type: ft,
            path_fd: fd,
            host_key: HostInodeKey::Lower {
                dev: st.st.st_dev,
                ino: st.st.st_ino,
            },
            st_ino: compute_st_ino(1, st.st.st_ino),
            host_st: st,
            logical_path: child_logical,
        })
    }

    /// Register or claim a resolved child in the inode table (incrementing refcount by 1).
    fn intern_resolved(&self, parent_ino: u64, res: ResolvedChild) -> io::Result<Entry> {
        let is_upper = matches!(
            res.origin,
            InodeOrigin::UpperFile { .. } | InodeOrigin::MergedDir { in_upper: true, .. }
        );

        let (ino, st_ino) = {
            let mut tbl = self.inodes.write().unwrap();
            if self.revoked.load(Ordering::Acquire) {
                return Err(io::Error::from_raw_os_error(libc::ESTALE));
            }
            if let Some(&existing_ino) = tbl
                .by_host_key
                .get(&res.host_key)
                .or_else(|| tbl.by_path.get(&res.logical_path))
            {
                if let Some(node) = tbl.by_ino.get(&existing_ino).cloned() {
                    tbl.by_path.insert(res.logical_path.clone(), existing_ino);
                    node.refcount.fetch_add(1, Ordering::Relaxed);
                    (node.ino, node.st_ino)
                } else {
                    // Stale index entry; fall through to allocate fresh.
                    self.insert_new_inode_locked(&mut tbl, parent_ino, &res)?
                }
            } else {
                self.insert_new_inode_locked(&mut tbl, parent_ino, &res)?
            }
        };

        let mut st = res.host_st.st;
        self.apply_vstat_to_stat(&mut st, &res.logical_path, is_upper, st_ino);

        Ok(Entry {
            inode: ino,
            generation: 0,
            attr: st,
            attr_flags: 0,
            attr_timeout: self.attr_timeout,
            entry_timeout: self.entry_timeout,
        })
    }

    fn insert_new_inode_locked(
        &self,
        tbl: &mut InodeTableInner,
        parent_ino: u64,
        res: &ResolvedChild,
    ) -> io::Result<(u64, u64)> {
        if tbl.by_ino.len() >= MAX_OVL_INODES {
            return Err(io::Error::from_raw_os_error(libc::EMFILE));
        }
        let ino = allocate_id()?;
        let fd_dup = res.path_fd.try_clone()?;
        let node = Arc::new(OverlayInode {
            ino,
            st_ino: res.st_ino,
            file_type: res.file_type,
            refcount: AtomicU64::new(1),
            copy_up_mu: Mutex::new(()),
            state: RwLock::new(InodeState {
                origin: res.origin.clone(),
                logical_path: Some(res.logical_path.clone()),
                path_fd: Some(fd_dup),
                host_key: Some(res.host_key),
                parent_ino,
            }),
        });
        tbl.by_ino.insert(ino, node);
        tbl.by_path.insert(res.logical_path.clone(), ino);
        tbl.by_host_key.insert(res.host_key, ino);
        Ok((ino, res.st_ino))
    }

    /// Ensure an `OverlayInode` is backed by `upper/` (performing atomic copy-up for lower
    /// files or `mkdir_p_upper` for lower directories). Preserves FUSE `ino` and `st_ino`.
    fn ensure_upper(&self, node: &Arc<OverlayInode>, truncate_zero: bool) -> io::Result<()> {
        // Fast check without taking copy_up_mu.
        {
            let st = node.state.read().unwrap();
            match &st.origin {
                InodeOrigin::UpperFile { .. } => return Ok(()),
                InodeOrigin::MergedDir { in_upper: true, .. } => return Ok(()),
                _ => {}
            }
        }

        let _cu_guard = node.copy_up_mu.lock().unwrap();
        let (origin_snap, logical_snap, old_key) = {
            let st = node.state.read().unwrap();
            match &st.origin {
                InodeOrigin::UpperFile { .. } => return Ok(()),
                InodeOrigin::MergedDir { in_upper: true, .. } => return Ok(()),
                other => (other.clone(), st.logical_path.clone(), st.host_key),
            }
        };

        let logical_path =
            logical_snap.ok_or_else(|| io::Error::from_raw_os_error(libc::ENOENT))?;

        match origin_snap {
            InodeOrigin::MergedDir {
                rel_path,
                opaque,
                lower_path,
                ..
            } => {
                let up_dir_fd = self.mkdir_p_upper(&rel_path, Some(&lower_path))?;
                let up_st = statx(&up_dir_fd, None)?;
                let new_key = HostInodeKey::Upper {
                    dev: up_st.st.st_dev,
                    ino: up_st.st.st_ino,
                };
                let path_fd = open_child_raw(up_dir_fd.as_raw_fd(), ".", libc::O_PATH, 0)?;

                // Preserve lower directory vstat in upper_meta if not already present.
                if self.vstat.get_upper(&rel_path).is_none() {
                    if let Some(lst) = self.lower_stat(&lower_path)? {
                        let vs = self.effective_lower_vstat(lst.st.st_mode);
                        self.vstat.set_upper(&rel_path, vs)?;
                    }
                }

                {
                    let mut st = node.state.write().unwrap();
                    st.origin = InodeOrigin::MergedDir {
                        rel_path: rel_path.clone(),
                        in_upper: true,
                        opaque,
                        lower_path,
                    };
                    st.path_fd = Some(path_fd);
                    st.host_key = Some(new_key);
                }
                {
                    let mut tbl = self.inodes.write().unwrap();
                    if let Some(ok) = old_key {
                        tbl.by_host_key.remove(&ok);
                    }
                    tbl.by_host_key.insert(new_key, node.ino);
                }
                Ok(())
            }

            InodeOrigin::LowerFile {
                rel_path: lower_rel,
            } => {
                let (parent_rel, base_name) = split_parent_base(&logical_path);
                let (lower_parent_rel, _) = split_parent_base(&lower_rel);
                let upper_parent_fd = self.mkdir_p_upper(parent_rel, Some(lower_parent_rel))?;

                let lower_fd = self.lower_dir.as_raw_fd();
                let src_path_fd =
                    open_rel_at(lower_fd, &lower_rel, libc::O_PATH | libc::O_NOFOLLOW)?;
                let src_st = statx(&src_path_fd, None)?;
                let ft = src_st.st.st_mode & libc::S_IFMT;

                let tmp_name = format!(
                    "cu_{}_{}",
                    node.ino,
                    self.work_seq.fetch_add(1, Ordering::Relaxed)
                );

                match ft {
                    libc::S_IFREG => {
                        let file_size = src_st.st.st_size.max(0) as u64;
                        let mut dst = open_child_raw(
                            self.work_dir.as_raw_fd(),
                            &tmp_name,
                            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW,
                            0o660,
                        )?;
                        // SAFETY: valid fd.
                        let _ = unsafe { libc::fchmod(dst.as_raw_fd(), 0o660) };

                        if !truncate_zero && file_size > 0 {
                            let mut src = match reopen_fd_through_proc(
                                &src_path_fd,
                                libc::O_RDONLY | libc::O_CLOEXEC,
                                &self.proc_self_fd,
                            ) {
                                Ok(f) => f,
                                Err(e) => {
                                    drop(dst);
                                    let _ =
                                        unlink_child_at(self.work_dir.as_raw_fd(), &tmp_name, 0);
                                    return Err(e);
                                }
                            };
                            if let Err(e) = copy_file_contents(&mut src, &mut dst) {
                                drop(dst);
                                let _ = unlink_child_at(self.work_dir.as_raw_fd(), &tmp_name, 0);
                                return Err(e);
                            }
                        }

                        // Preserve timestamps from lower file.
                        let times = [
                            libc::timespec {
                                tv_sec: src_st.st.st_atime,
                                tv_nsec: src_st.st.st_atime_nsec,
                            },
                            libc::timespec {
                                tv_sec: src_st.st.st_mtime,
                                tv_nsec: src_st.st.st_mtime_nsec,
                            },
                        ];
                        // SAFETY: valid fd and times array.
                        let _ = unsafe { libc::futimens(dst.as_raw_fd(), times.as_ptr()) };
                        drop(dst);

                        if let Err(e) = rename_child_at(
                            self.work_dir.as_raw_fd(),
                            &tmp_name,
                            upper_parent_fd.as_raw_fd(),
                            base_name,
                        ) {
                            let _ = unlink_child_at(self.work_dir.as_raw_fd(), &tmp_name, 0);
                            return Err(e);
                        }
                    }

                    libc::S_IFLNK => {
                        let target = self.readlink_from_fd(&src_path_fd)?;
                        let c_target = CString::new(target).map_err(|_| einval())?;
                        let c_tmp = CString::new(tmp_name.as_str()).map_err(|_| einval())?;
                        // SAFETY: valid fds and C strings.
                        let rc = unsafe {
                            libc::symlinkat(
                                c_target.as_ptr(),
                                self.work_dir.as_raw_fd(),
                                c_tmp.as_ptr(),
                            )
                        };
                        if rc < 0 {
                            return Err(io::Error::last_os_error());
                        }
                        if let Err(e) = rename_child_at(
                            self.work_dir.as_raw_fd(),
                            &tmp_name,
                            upper_parent_fd.as_raw_fd(),
                            base_name,
                        ) {
                            let _ = unlink_child_at(self.work_dir.as_raw_fd(), &tmp_name, 0);
                            return Err(e);
                        }
                    }

                    libc::S_IFIFO | libc::S_IFSOCK => {
                        let c_tmp = CString::new(tmp_name.as_str()).map_err(|_| einval())?;
                        // SAFETY: valid fd and C string.
                        let rc = unsafe {
                            libc::mknodat(self.work_dir.as_raw_fd(), c_tmp.as_ptr(), ft | 0o660, 0)
                        };
                        if rc < 0 {
                            return Err(io::Error::last_os_error());
                        }
                        if let Err(e) = rename_child_at(
                            self.work_dir.as_raw_fd(),
                            &tmp_name,
                            upper_parent_fd.as_raw_fd(),
                            base_name,
                        ) {
                            let _ = unlink_child_at(self.work_dir.as_raw_fd(), &tmp_name, 0);
                            return Err(e);
                        }
                    }

                    _ => return Err(io::Error::from_raw_os_error(libc::EPERM)),
                }

                // Persist the lower file's virtual uid/gid/mode into upper VStat if not already set.
                if self.vstat.get_upper(&logical_path).is_none() {
                    let vs = self.effective_lower_vstat(src_st.st.st_mode);
                    self.vstat.set_upper(&logical_path, vs)?;
                }

                let new_path_fd = open_child_raw(
                    upper_parent_fd.as_raw_fd(),
                    base_name,
                    libc::O_PATH | libc::O_NOFOLLOW,
                    0,
                )?;
                let new_st = statx(&new_path_fd, None)?;
                let new_key = HostInodeKey::Upper {
                    dev: new_st.st.st_dev,
                    ino: new_st.st.st_ino,
                };

                {
                    let mut st = node.state.write().unwrap();
                    st.origin = InodeOrigin::UpperFile {
                        rel_path: logical_path,
                    };
                    st.path_fd = Some(new_path_fd);
                    st.host_key = Some(new_key);
                }
                {
                    let mut tbl = self.inodes.write().unwrap();
                    if let Some(ok) = old_key {
                        tbl.by_host_key.remove(&ok);
                    }
                    tbl.by_host_key.insert(new_key, node.ino);
                }
                Ok(())
            }

            InodeOrigin::UpperFile { .. } => Ok(()),
        }
    }

    fn readlink_from_fd(&self, fd: &File) -> io::Result<Vec<u8>> {
        let mut buf = vec![0u8; libc::PATH_MAX as usize];
        // SAFETY: valid fd, empty C string reads link target of the O_PATH symlink fd directly.
        let n = unsafe {
            libc::readlinkat(
                fd.as_raw_fd(),
                EMPTY_CSTR.as_ptr().cast::<libc::c_char>(),
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        buf.truncate(n as usize);
        Ok(buf)
    }

    /// Build a merged directory entry snapshot for a `MergedDir` (used by `opendir` & `is_dir_empty`).
    /// `opened_primary_dir` may supply an already-opened `O_RDONLY|O_DIRECTORY` fd for the primary
    /// backing directory to avoid unnecessary path walks.
    fn build_merged_dirents(
        &self,
        dir_ino: u64,
        parent_ino: u64,
        origin: &InodeOrigin,
        opened_primary_dir: Option<File>,
    ) -> io::Result<Vec<DirSnapshotEntry>> {
        let (rel_path, in_upper, opaque, lower_path) = match origin {
            InodeOrigin::MergedDir {
                rel_path,
                in_upper,
                opaque,
                lower_path,
            } => (rel_path.as_str(), *in_upper, *opaque, lower_path.as_str()),
            _ => return Err(io::Error::from_raw_os_error(libc::ENOTDIR)),
        };

        let mut entries = Vec::new();
        entries.push(DirSnapshotEntry {
            ino: dir_ino,
            offset: 1,
            type_: libc::DT_DIR as u32,
            name: CString::new(".").unwrap(),
        });
        entries.push(DirSnapshotEntry {
            ino: parent_ino,
            offset: 2,
            type_: libc::DT_DIR as u32,
            name: CString::new("..").unwrap(),
        });

        let mut seen: HashSet<String> = HashSet::new();
        let mut whiteouts: HashSet<String> = HashSet::new();
        let mut next_off: u64 = 3;
        let mut primary_dir = opened_primary_dir;

        let tbl = self.inodes.read().unwrap();

        // 1. Scan upper directory first.
        if in_upper {
            let up_fd = match primary_dir.take() {
                Some(f) => f,
                None => open_rel_at(
                    self.upper_dir.as_raw_fd(),
                    rel_path,
                    libc::O_RDONLY | libc::O_DIRECTORY,
                )?,
            };
            {
                for (name, d_ino, d_type) in read_all_dirents(up_fd.as_raw_fd())? {
                    let nb = name.as_bytes();
                    if nb == OPAQUE_MARKER_BYTES {
                        continue;
                    }
                    if let Some(target) = nb.strip_prefix(WHITEOUT_PREFIX) {
                        if let Ok(t_str) = std::str::from_utf8(target) {
                            whiteouts.insert(t_str.to_string());
                        }
                        continue;
                    }
                    if is_hidden_name(nb) {
                        continue;
                    }
                    if seen.insert(name.clone()) {
                        let child_path = join_rel(rel_path, &name);
                        let visible_ino = tbl
                            .by_path
                            .get(&child_path)
                            .and_then(|id| tbl.by_ino.get(id))
                            .map(|n| n.st_ino)
                            .unwrap_or_else(|| compute_st_ino(0, d_ino));
                        if let Ok(cname) = CString::new(name) {
                            entries.push(DirSnapshotEntry {
                                ino: visible_ino,
                                offset: next_off,
                                type_: d_type,
                                name: cname,
                            });
                            next_off += 1;
                        }
                    }
                }
            }
        }

        if !opaque {
            let dir_fd = match primary_dir {
                Some(f) => f,
                None => open_rel_at(
                    self.lower_dir.as_raw_fd(),
                    lower_path,
                    libc::O_RDONLY | libc::O_DIRECTORY,
                )?,
            };
            for (name, d_ino, d_type) in read_all_dirents(dir_fd.as_raw_fd())? {
                let nb = name.as_bytes();
                if is_hidden_name(nb) {
                    continue;
                }
                if whiteouts.contains(&name) {
                    continue;
                }
                if seen.insert(name.clone()) {
                    let child_path = join_rel(rel_path, &name);
                    let visible_ino = tbl
                        .by_path
                        .get(&child_path)
                        .and_then(|id| tbl.by_ino.get(id))
                        .map(|n| n.st_ino)
                        .unwrap_or_else(|| compute_st_ino(1, d_ino));
                    if let Ok(cname) = CString::new(name) {
                        entries.push(DirSnapshotEntry {
                            ino: visible_ino,
                            offset: next_off,
                            type_: d_type,
                            name: cname,
                        });
                        next_off += 1;
                    }
                }
            }
        }

        Ok(entries)
    }

    /// Check whether a merged directory has zero visible entries (excluding `.` and `..`).
    fn is_merged_dir_empty(&self, origin: &InodeOrigin) -> io::Result<bool> {
        let entries = self.build_merged_dirents(0, 0, origin, None)?;
        Ok(entries.len() <= 2)
    }

    // ────────────────────────────────────────────────────────────────────────
    // FUSE FileSystem operations
    // ────────────────────────────────────────────────────────────────────────

    pub fn lookup(&self, _ctx: Context, parent: u64, name: &Name<'_>) -> io::Result<Entry> {
        let name_str = name
            .to_str()
            .map_err(|_| io::Error::from_raw_os_error(libc::ENOENT))?;
        if is_hidden_name(name.to_bytes()) {
            return Err(io::Error::from_raw_os_error(libc::ENOENT));
        }

        let parent_node = self.get_inode(parent)?;
        let resolved = {
            let st = parent_node.state.read().unwrap();
            let pfd = st.path_fd.as_ref().map(|f| f.as_raw_fd());
            self.resolve_child_with_fd(&st.origin, pfd, name_str)?
        };
        self.intern_resolved(parent, resolved)
    }

    pub fn forget(&self, _ctx: Context, inode: u64, count: u64) {
        if inode == self.alias_ino {
            #[allow(deprecated)]
            let _ = self
                .alias_refs
                .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |refs| {
                    Some(refs.saturating_sub(count))
                });
            return;
        }
        let mut tbl = self.inodes.write().unwrap();
        let should_remove = if let Some(node) = tbl.by_ino.get(&inode) {
            loop {
                let rc = node.refcount.load(Ordering::Relaxed);
                let next = rc.saturating_sub(count);
                if node
                    .refcount
                    .compare_exchange(rc, next, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
                {
                    break next == 0;
                }
            }
        } else {
            false
        };

        if should_remove {
            if let Some(node) = tbl.by_ino.remove(&inode) {
                let st = node.state.read().unwrap();
                if let Some(ref lp) = st.logical_path {
                    if tbl.by_path.get(lp) == Some(&inode) {
                        tbl.by_path.remove(lp);
                    }
                }
                if let Some(ref hk) = st.host_key {
                    if tbl.by_host_key.get(hk) == Some(&inode) {
                        tbl.by_host_key.remove(hk);
                    }
                }
            }
        }
    }

    pub fn batch_forget(&self, ctx: Context, requests: Vec<(u64, u64)>) {
        for (ino, count) in requests {
            self.forget(ctx, ino, count);
        }
    }

    pub fn getattr(
        &self,
        _ctx: Context,
        inode: u64,
        handle: Option<u64>,
    ) -> io::Result<(libc::stat64, Duration)> {
        if inode == self.alias_ino {
            return Ok((self.alias_attr()?, Duration::ZERO));
        }
        let node = self.get_inode(inode)?;
        let st_state = node.state.read().unwrap();

        let host_st = if let Some(fh) = handle {
            let h = self.get_handle(inode, fh)?;
            match &h.kind {
                HandleKind::File { file, .. } => {
                    let f = file.read().unwrap();
                    statx(&*f, None)?
                }
                HandleKind::Dir { .. } => {
                    let pfd = st_state.path_fd.as_ref().ok_or_else(ebadf)?;
                    statx(pfd, None)?
                }
            }
        } else {
            let pfd = st_state.path_fd.as_ref().ok_or_else(ebadf)?;
            statx(pfd, None)?
        };

        let logical = st_state.logical_path.as_deref().unwrap_or("");
        let is_upper = matches!(
            st_state.origin,
            InodeOrigin::UpperFile { .. } | InodeOrigin::MergedDir { in_upper: true, .. }
        );

        let mut st = host_st.st;
        self.apply_vstat_to_stat(&mut st, logical, is_upper, node.st_ino);

        // Return `self.attr_timeout` even for `self.root_ino` (matching `PassthroughFs::getattr`):
        // `lookup_root()` still zeroes entry/attr timeouts at `/mnt/volumes/<alias>` for
        // cross-generation revalidation, while `/` attribute caching avoids a `FUSE_GETATTR("/")`
        // round-trip on every absolute path walk inside the guest chroot.
        Ok((st, self.attr_timeout))
    }

    pub fn setattr(
        &self,
        ctx: Context,
        inode: u64,
        attr: libc::stat64,
        handle: Option<u64>,
        valid: SetattrValid,
    ) -> io::Result<(libc::stat64, Duration)> {
        let node = self.get_inode(inode)?;

        let needs_truncate = valid.contains(SetattrValid::SIZE);
        let truncate_zero = needs_truncate && attr.st_size == 0;
        let is_symlink = node.file_type == libc::S_IFLNK;

        // Ownership and mode overrides do not require copying lower data.
        if needs_truncate
            || valid.intersects(
                SetattrValid::ATIME
                    | SetattrValid::MTIME
                    | SetattrValid::ATIME_NOW
                    | SetattrValid::MTIME_NOW,
            )
        {
            self.ensure_upper(&node, truncate_zero)?;
        }

        // 1. Handle size truncation (regular files only).
        if needs_truncate {
            let new_size = attr.st_size;
            if new_size < 0 {
                return Err(einval());
            }
            let fd_file: File = if let Some(fh) = handle {
                let h = self.get_handle(inode, fh)?;
                match &h.kind {
                    HandleKind::File { file, .. } => file.read().unwrap().try_clone()?,
                    HandleKind::Dir { .. } => {
                        return Err(io::Error::from_raw_os_error(libc::EISDIR))
                    }
                }
            } else {
                let st_state = node.state.read().unwrap();
                let pfd = st_state.path_fd.as_ref().ok_or_else(ebadf)?;
                reopen_fd_through_proc(pfd, libc::O_WRONLY | libc::O_CLOEXEC, &self.proc_self_fd)?
            };

            // SAFETY: valid fd.
            let rc = unsafe { libc::ftruncate64(fd_file.as_raw_fd(), new_size) };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
        }

        // 2. Handle timestamps (ATIME / MTIME).
        if valid.intersects(SetattrValid::ATIME | SetattrValid::MTIME) && !is_symlink {
            let mut tvs = [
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
                tvs[0].tv_nsec = libc::UTIME_NOW;
            } else if valid.contains(SetattrValid::ATIME) {
                tvs[0].tv_sec = attr.st_atime;
                tvs[0].tv_nsec = attr.st_atime_nsec;
            }
            if valid.contains(SetattrValid::MTIME_NOW) {
                tvs[1].tv_nsec = libc::UTIME_NOW;
            } else if valid.contains(SetattrValid::MTIME) {
                tvs[1].tv_sec = attr.st_mtime;
                tvs[1].tv_nsec = attr.st_mtime_nsec;
            }

            if let Some(fh) = handle {
                let h = self.get_handle(inode, fh)?;
                if let HandleKind::File { file, .. } = &h.kind {
                    let f = file.read().unwrap();
                    // SAFETY: valid fd and timespec array.
                    let rc = unsafe { libc::futimens(f.as_raw_fd(), tvs.as_ptr()) };
                    if rc < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
            } else {
                let st_state = node.state.read().unwrap();
                if let Some(ref lp) = st_state.logical_path {
                    let (p_rel, base) = split_parent_base(lp);
                    if base.is_empty() {
                        let rc = unsafe {
                            libc::utimensat(
                                self.upper_dir.as_raw_fd(),
                                b".\0".as_ptr().cast::<libc::c_char>(),
                                tvs.as_ptr(),
                                0,
                            )
                        };
                        if rc < 0 {
                            return Err(io::Error::last_os_error());
                        }
                    } else if let Ok(pfd) = open_rel_at(
                        self.upper_dir.as_raw_fd(),
                        p_rel,
                        libc::O_PATH | libc::O_DIRECTORY,
                    ) {
                        let c_base = CString::new(base).map_err(|_| einval())?;
                        // SAFETY: valid dir fd and C string, AT_SYMLINK_NOFOLLOW prevents escape.
                        let rc = unsafe {
                            libc::utimensat(
                                pfd.as_raw_fd(),
                                c_base.as_ptr(),
                                tvs.as_ptr(),
                                libc::AT_SYMLINK_NOFOLLOW,
                            )
                        };
                        if rc < 0 {
                            return Err(io::Error::last_os_error());
                        }
                    }
                }
            }
        }

        // 3. Handle virtual UID / GID / MODE in VStatStore (NEVER host fchownat/fchmod!).
        if valid.intersects(SetattrValid::UID | SetattrValid::GID | SetattrValid::MODE) {
            let logical = node.state.read().unwrap().logical_path.clone();
            if let Some(lp) = logical {
                self.vstat.update_upper(&lp, |entry| {
                    if valid.contains(SetattrValid::UID) {
                        entry.uid = Some(attr.st_uid);
                    }
                    if valid.contains(SetattrValid::GID) {
                        entry.gid = Some(attr.st_gid);
                    }
                    if valid.contains(SetattrValid::MODE) {
                        entry.mode = Some(attr.st_mode & 0o7777);
                    } else if valid.contains(SetattrValid::KILL_SUIDGID) {
                        if let Some(m) = entry.mode {
                            entry.mode = Some(m & !(libc::S_ISUID | libc::S_ISGID));
                        }
                    }
                })?;
            }
        }

        self.getattr(ctx, inode, handle)
    }

    pub fn readlink(&self, _ctx: Context, inode: u64) -> io::Result<Vec<u8>> {
        let node = self.get_inode(inode)?;
        if node.file_type != libc::S_IFLNK {
            return Err(einval());
        }
        let st = node.state.read().unwrap();
        let pfd = st.path_fd.as_ref().ok_or_else(ebadf)?;
        self.readlink_from_fd(pfd)
    }

    pub fn open(
        &self,
        _ctx: Context,
        inode: u64,
        _kill_priv: bool,
        flags: u32,
    ) -> io::Result<(Option<u64>, OpenOptions)> {
        let node = self.get_inode(inode)?;
        let acc_mode = (flags as i32) & libc::O_ACCMODE;
        let is_write = acc_mode == libc::O_WRONLY
            || acc_mode == libc::O_RDWR
            || (flags as i32 & libc::O_TRUNC) != 0;

        if is_write {
            let truncate_zero = (flags as i32 & libc::O_TRUNC) != 0;
            self.ensure_upper(&node, truncate_zero)?;
        }

        let mut open_flags = (flags as i32) & !libc::O_APPEND & !libc::O_NOATIME;
        // Strip O_CREAT/O_EXCL for reopen_fd_through_proc (file already exists).
        open_flags &= !(libc::O_CREAT | libc::O_EXCL);

        let file = {
            let st = node.state.read().unwrap();
            let pfd = st.path_fd.as_ref().ok_or_else(ebadf)?;
            reopen_fd_through_proc(pfd, open_flags | libc::O_CLOEXEC, &self.proc_self_fd)?
        };

        let fh = self.insert_handle(OverlayHandle {
            inode,
            kind: HandleKind::File {
                file: RwLock::new(file),
                flags,
            },
        })?;

        Ok((Some(fh), self.open_options_for_file()))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create(
        &self,
        ctx: Context,
        parent: u64,
        name: &Name<'_>,
        mode: u32,
        _kill_priv: bool,
        flags: u32,
        umask: u32,
        _extensions: Extensions,
    ) -> io::Result<(Entry, Option<u64>, OpenOptions)> {
        let name_str = name.to_str().map_err(|_| einval())?;
        if is_hidden_name(name.to_bytes()) {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }

        let parent_node = self.get_inode(parent)?;
        self.ensure_upper(&parent_node, false)?;

        let parent_origin = parent_node.state.read().unwrap().origin.clone();
        let parent_rel = match &parent_origin {
            InodeOrigin::MergedDir { rel_path, .. } => rel_path.clone(),
            _ => return Err(io::Error::from_raw_os_error(libc::ENOTDIR)),
        };

        // Respect existing file (upper or lower): fail EEXIST if O_EXCL, otherwise
        // delegate to intern + open (preserving lower content when O_TRUNC is unset!).
        if let Some(existing) = self.existing_child(&parent_origin, name_str)? {
            if (flags as i32 & libc::O_EXCL) != 0 {
                return Err(io::Error::from_raw_os_error(libc::EEXIST));
            }
            if existing.file_type == libc::S_IFDIR {
                return Err(io::Error::from_raw_os_error(libc::EISDIR));
            }
            let entry = self.intern_resolved(parent, existing)?;
            let (fh, opts) = self.open(ctx, entry.inode, _kill_priv, flags)?;
            return Ok((entry, fh, opts));
        }

        let upper_parent_fd = open_rel_at(
            self.upper_dir.as_raw_fd(),
            &parent_rel,
            libc::O_RDONLY | libc::O_DIRECTORY,
        )?;

        let mut open_flags = (flags as i32) & !libc::O_APPEND & !libc::O_NOATIME;
        open_flags |= libc::O_CREAT | libc::O_NOFOLLOW;
        // Host file is always 0o660 so sandvmm (0-cap) can read/write regardless of guest mode.
        let file = open_child_raw(upper_parent_fd.as_raw_fd(), name_str, open_flags, 0o660)?;
        // SAFETY: valid fd.
        let _ = unsafe { libc::fchmod(file.as_raw_fd(), 0o660) };
        remove_whiteout_in(upper_parent_fd.as_raw_fd(), name_str)?;
        let logical_path = join_rel(&parent_rel, name_str);
        let guest_perm = (mode & !umask) & 0o7777;
        self.vstat.set_upper(
            &logical_path,
            VStatEntry {
                uid: Some(ctx.uid),
                gid: Some(ctx.gid),
                mode: Some(guest_perm),
                ..Default::default()
            },
        )?;

        let path_fd = open_child_raw(
            upper_parent_fd.as_raw_fd(),
            name_str,
            libc::O_PATH | libc::O_NOFOLLOW,
            0,
        )?;
        let st = statx(&path_fd, None)?;
        let st_ino = compute_st_ino(0, st.st.st_ino);
        let host_key = HostInodeKey::Upper {
            dev: st.st.st_dev,
            ino: st.st.st_ino,
        };
        let resolved = ResolvedChild {
            origin: InodeOrigin::UpperFile {
                rel_path: logical_path.clone(),
            },
            file_type: libc::S_IFREG,
            path_fd,
            host_st: st,
            host_key,
            st_ino,
            logical_path,
        };

        let entry = self.intern_resolved(parent, resolved)?;
        let fh = self.insert_handle(OverlayHandle {
            inode: entry.inode,
            kind: HandleKind::File {
                file: RwLock::new(file),
                flags,
            },
        })?;

        Ok((entry, Some(fh), self.open_options_for_file()))
    }

    pub fn mkdir(
        &self,
        ctx: Context,
        parent: u64,
        name: &Name<'_>,
        mode: u32,
        umask: u32,
        _extensions: Extensions,
    ) -> io::Result<Entry> {
        let name_str = name.to_str().map_err(|_| einval())?;
        if is_hidden_name(name.to_bytes()) {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }

        let parent_node = self.get_inode(parent)?;
        self.ensure_upper(&parent_node, false)?;

        let parent_origin = parent_node.state.read().unwrap().origin.clone();
        if self.existing_child(&parent_origin, name_str)?.is_some() {
            return Err(io::Error::from_raw_os_error(libc::EEXIST));
        }

        let parent_rel = match &parent_origin {
            InodeOrigin::MergedDir { rel_path, .. } => rel_path.clone(),
            _ => return Err(io::Error::from_raw_os_error(libc::ENOTDIR)),
        };

        let upper_parent_fd = open_rel_at(
            self.upper_dir.as_raw_fd(),
            &parent_rel,
            libc::O_RDONLY | libc::O_DIRECTORY,
        )?;
        let had_wh = child_exists_at(upper_parent_fd.as_raw_fd(), &whiteout_name(name_str))?;
        let lower_had = self.child_exists_in_lower(&parent_origin, name_str)?;
        let needs_opaque = had_wh || lower_had;

        if needs_opaque {
            // Publish the empty replacement with its marker already in place.
            let staged = format!("dir_{}", allocate_id()?);
            mkdir_at(self.work_dir.as_raw_fd(), &staged, 0o2770)?;
            let dir = open_dir_nofollow(self.work_dir.as_raw_fd(), &staged)?;
            create_opaque_marker_in(dir.as_raw_fd())?;
            rename_child_at(
                self.work_dir.as_raw_fd(),
                &staged,
                upper_parent_fd.as_raw_fd(),
                name_str,
            )?;
            remove_whiteout_in(upper_parent_fd.as_raw_fd(), name_str)?;
        } else {
            mkdir_at(upper_parent_fd.as_raw_fd(), name_str, 0o2770)?;
        }

        let logical_path = join_rel(&parent_rel, name_str);
        let guest_perm = (mode & !umask) & 0o7777;
        self.vstat.set_upper(
            &logical_path,
            VStatEntry {
                uid: Some(ctx.uid),
                gid: Some(ctx.gid),
                mode: Some(guest_perm),
                opaque: needs_opaque,
                ..Default::default()
            },
        )?;

        let path_fd = open_child_raw(
            upper_parent_fd.as_raw_fd(),
            name_str,
            libc::O_PATH | libc::O_NOFOLLOW,
            0,
        )?;
        let st = statx(&path_fd, None)?;
        let st_ino = compute_st_ino(0, st.st.st_ino);
        let host_key = HostInodeKey::Upper {
            dev: st.st.st_dev,
            ino: st.st.st_ino,
        };

        let resolved = ResolvedChild {
            origin: InodeOrigin::MergedDir {
                rel_path: logical_path.clone(),
                in_upper: true,
                opaque: true,
                lower_path: logical_path.clone(),
            },
            file_type: libc::S_IFDIR,
            path_fd,
            host_st: st,
            host_key,
            st_ino,
            logical_path,
        };
        self.intern_resolved(parent, resolved)
    }

    pub fn symlink(
        &self,
        ctx: Context,
        linkname: &CStr,
        parent: u64,
        name: &Name<'_>,
        _extensions: Extensions,
    ) -> io::Result<Entry> {
        let name_str = name.to_str().map_err(|_| einval())?;
        if is_hidden_name(name.to_bytes()) {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }

        let parent_node = self.get_inode(parent)?;
        self.ensure_upper(&parent_node, false)?;

        let parent_origin = parent_node.state.read().unwrap().origin.clone();
        if self.existing_child(&parent_origin, name_str)?.is_some() {
            return Err(io::Error::from_raw_os_error(libc::EEXIST));
        }

        let parent_rel = match &parent_origin {
            InodeOrigin::MergedDir { rel_path, .. } => rel_path.clone(),
            _ => return Err(io::Error::from_raw_os_error(libc::ENOTDIR)),
        };

        let upper_parent_fd = open_rel_at(
            self.upper_dir.as_raw_fd(),
            &parent_rel,
            libc::O_RDONLY | libc::O_DIRECTORY,
        )?;

        let c_name = CString::new(name_str).map_err(|_| einval())?;
        // SAFETY: valid dir fd and NUL-terminated C strings.
        let rc = unsafe {
            libc::symlinkat(
                linkname.as_ptr(),
                upper_parent_fd.as_raw_fd(),
                c_name.as_ptr(),
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        remove_whiteout_in(upper_parent_fd.as_raw_fd(), name_str)?;
        let logical_path = join_rel(&parent_rel, name_str);
        self.vstat.set_upper(
            &logical_path,
            VStatEntry {
                uid: Some(ctx.uid),
                gid: Some(ctx.gid),
                mode: Some(0o777),
                ..Default::default()
            },
        )?;

        let path_fd = open_child_raw(
            upper_parent_fd.as_raw_fd(),
            name_str,
            libc::O_PATH | libc::O_NOFOLLOW,
            0,
        )?;
        let st = statx(&path_fd, None)?;
        let st_ino = compute_st_ino(0, st.st.st_ino);
        let host_key = HostInodeKey::Upper {
            dev: st.st.st_dev,
            ino: st.st.st_ino,
        };
        let resolved = ResolvedChild {
            origin: InodeOrigin::UpperFile {
                rel_path: logical_path.clone(),
            },
            file_type: libc::S_IFLNK,
            path_fd,
            host_st: st,
            host_key,
            st_ino,
            logical_path,
        };
        self.intern_resolved(parent, resolved)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn mknod(
        &self,
        ctx: Context,
        parent: u64,
        name: &Name<'_>,
        mode: u32,
        rdev: u32,
        umask: u32,
        _extensions: Extensions,
    ) -> io::Result<Entry> {
        let name_str = name.to_str().map_err(|_| einval())?;
        if is_hidden_name(name.to_bytes()) {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }

        let ft = mode & libc::S_IFMT;
        // Block/char device node creation is forbidden under 0-cap sandvmm (and warden drops CAP_MKNOD).
        if !matches!(ft, libc::S_IFREG | libc::S_IFIFO | libc::S_IFSOCK | 0) {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
        let eff_ft = if ft == 0 { libc::S_IFREG } else { ft };

        let parent_node = self.get_inode(parent)?;
        self.ensure_upper(&parent_node, false)?;

        let parent_origin = parent_node.state.read().unwrap().origin.clone();
        if self.existing_child(&parent_origin, name_str)?.is_some() {
            return Err(io::Error::from_raw_os_error(libc::EEXIST));
        }
        let parent_rel = match &parent_origin {
            InodeOrigin::MergedDir { rel_path, .. } => rel_path.clone(),
            _ => return Err(io::Error::from_raw_os_error(libc::ENOTDIR)),
        };

        let upper_parent_fd = open_rel_at(
            self.upper_dir.as_raw_fd(),
            &parent_rel,
            libc::O_RDONLY | libc::O_DIRECTORY,
        )?;

        let c_name = CString::new(name_str).map_err(|_| einval())?;
        let host_mode = eff_ft | mode_perm_to_host_mode(eff_ft);
        // SAFETY: valid dir fd and C string.
        let rc =
            unsafe { libc::mknodat(upper_parent_fd.as_raw_fd(), c_name.as_ptr(), host_mode, 0) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        remove_whiteout_in(upper_parent_fd.as_raw_fd(), name_str)?;

        let logical_path = join_rel(&parent_rel, name_str);
        let guest_perm = (mode & !umask) & 0o7777;
        self.vstat.set_upper(
            &logical_path,
            VStatEntry {
                uid: Some(ctx.uid),
                gid: Some(ctx.gid),
                mode: Some(guest_perm),
                rdev: if rdev != 0 { Some(rdev) } else { None },
                ..Default::default()
            },
        )?;

        let path_fd = open_child_raw(
            upper_parent_fd.as_raw_fd(),
            name_str,
            libc::O_PATH | libc::O_NOFOLLOW,
            0,
        )?;
        let st = statx(&path_fd, None)?;
        let st_ino = compute_st_ino(0, st.st.st_ino);
        let host_key = HostInodeKey::Upper {
            dev: st.st.st_dev,
            ino: st.st.st_ino,
        };
        let resolved = ResolvedChild {
            origin: InodeOrigin::UpperFile {
                rel_path: logical_path.clone(),
            },
            file_type: eff_ft,
            path_fd,
            host_st: st,
            host_key,
            st_ino,
            logical_path,
        };
        self.intern_resolved(parent, resolved)
    }

    pub fn unlink(&self, _ctx: Context, parent: u64, name: &Name<'_>) -> io::Result<()> {
        let name_str = name
            .to_str()
            .map_err(|_| io::Error::from_raw_os_error(libc::ENOENT))?;
        if is_hidden_name(name.to_bytes()) {
            return Err(io::Error::from_raw_os_error(libc::ENOENT));
        }

        let parent_node = self.get_inode(parent)?;
        self.ensure_upper(&parent_node, false)?;
        let parent_origin = parent_node.state.read().unwrap().origin.clone();

        let target = self.resolve_child(&parent_origin, name_str)?;
        if target.file_type == libc::S_IFDIR {
            return Err(io::Error::from_raw_os_error(libc::EISDIR));
        }

        let parent_rel = match &parent_origin {
            InodeOrigin::MergedDir { rel_path, .. } => rel_path.clone(),
            _ => return Err(io::Error::from_raw_os_error(libc::ENOTDIR)),
        };

        let upper_parent_fd = open_rel_at(
            self.upper_dir.as_raw_fd(),
            &parent_rel,
            libc::O_RDONLY | libc::O_DIRECTORY,
        )?;

        if self.child_exists_in_lower(&parent_origin, name_str)? {
            create_whiteout_in(upper_parent_fd.as_raw_fd(), name_str)?;
        }
        if matches!(target.origin, InodeOrigin::UpperFile { .. }) {
            unlink_child_at(upper_parent_fd.as_raw_fd(), name_str, 0)?;
        }

        let logical = join_rel(&parent_rel, name_str);
        self.vstat.delete_upper(&logical)?;

        // Detach path mapping for any resident inode (open FDs continue via their fds).
        self.detach_inode_path(&logical);
        Ok(())
    }

    pub fn rmdir(&self, _ctx: Context, parent: u64, name: &Name<'_>) -> io::Result<()> {
        let name_str = name
            .to_str()
            .map_err(|_| io::Error::from_raw_os_error(libc::ENOENT))?;
        if is_hidden_name(name.to_bytes()) {
            return Err(io::Error::from_raw_os_error(libc::ENOENT));
        }

        let parent_node = self.get_inode(parent)?;
        self.ensure_upper(&parent_node, false)?;
        let parent_origin = parent_node.state.read().unwrap().origin.clone();

        let target = self.resolve_child(&parent_origin, name_str)?;
        if target.file_type != libc::S_IFDIR {
            return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
        }

        // Verify the merged directory is logically empty before removing!
        if !self.is_merged_dir_empty(&target.origin)? {
            return Err(io::Error::from_raw_os_error(libc::ENOTEMPTY));
        }

        let parent_rel = match &parent_origin {
            InodeOrigin::MergedDir { rel_path, .. } => rel_path.clone(),
            _ => return Err(io::Error::from_raw_os_error(libc::ENOTDIR)),
        };

        let upper_parent_fd = open_rel_at(
            self.upper_dir.as_raw_fd(),
            &parent_rel,
            libc::O_RDONLY | libc::O_DIRECTORY,
        )?;

        if self.child_exists_in_lower(&parent_origin, name_str)? {
            create_whiteout_in(upper_parent_fd.as_raw_fd(), name_str)?;
        }
        if let InodeOrigin::MergedDir { in_upper: true, .. } = target.origin {
            remove_empty_upper_dir(upper_parent_fd.as_raw_fd(), name_str)?;
        }

        let logical = join_rel(&parent_rel, name_str);
        self.vstat.clear_prefix(&logical)?;
        self.detach_inode_path(&logical);
        Ok(())
    }

    pub fn link(
        &self,
        _ctx: Context,
        inode: u64,
        newparent: u64,
        newname: &Name<'_>,
    ) -> io::Result<Entry> {
        let newname_str = newname.to_str().map_err(|_| einval())?;
        if is_hidden_name(newname.to_bytes()) {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }

        let src_node = self.get_inode(inode)?;
        if src_node.file_type == libc::S_IFDIR {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
        // Copy-up lower file into upper/ first so hardlink shares the exact same upper inode.
        self.ensure_upper(&src_node, false)?;

        let parent_node = self.get_inode(newparent)?;
        self.ensure_upper(&parent_node, false)?;
        let parent_origin = parent_node.state.read().unwrap().origin.clone();
        if self.existing_child(&parent_origin, newname_str)?.is_some() {
            return Err(io::Error::from_raw_os_error(libc::EEXIST));
        }

        let parent_rel = match &parent_origin {
            InodeOrigin::MergedDir { rel_path, .. } => rel_path.clone(),
            _ => return Err(io::Error::from_raw_os_error(libc::ENOTDIR)),
        };

        let upper_parent_fd = open_rel_at(
            self.upper_dir.as_raw_fd(),
            &parent_rel,
            libc::O_RDONLY | libc::O_DIRECTORY,
        )?;

        let src_logical = {
            let st = src_node.state.read().unwrap();
            match &st.origin {
                InodeOrigin::UpperFile { rel_path } => rel_path.clone(),
                _ => return Err(io::Error::from_raw_os_error(libc::EXDEV)),
            }
        };

        let (src_p_rel, src_base) = split_parent_base(&src_logical);
        let src_parent_fd = open_rel_at(
            self.upper_dir.as_raw_fd(),
            src_p_rel,
            libc::O_RDONLY | libc::O_DIRECTORY,
        )?;
        let c_old = CString::new(src_base).map_err(|_| einval())?;
        let c_new = CString::new(newname_str).map_err(|_| einval())?;
        // SAFETY: valid directory fds and NUL-terminated C strings.
        let rc = unsafe {
            libc::linkat(
                src_parent_fd.as_raw_fd(),
                c_old.as_ptr(),
                upper_parent_fd.as_raw_fd(),
                c_new.as_ptr(),
                0,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        let new_logical = join_rel(&parent_rel, newname_str);
        if let Err(err) = self.vstat.link_upper(&src_logical, &new_logical) {
            let _ = unlink_child_at(upper_parent_fd.as_raw_fd(), newname_str, 0);
            return Err(err);
        }
        remove_whiteout_in(upper_parent_fd.as_raw_fd(), newname_str)?;

        // Increment refcount on the existing inode so both paths share the exact same FUSE nodeid!
        src_node.refcount.fetch_add(1, Ordering::Relaxed);
        {
            let mut tbl = self.inodes.write().unwrap();
            tbl.by_path.insert(new_logical.clone(), src_node.ino);
        }

        let host_st = stat_child_at(upper_parent_fd.as_raw_fd(), newname_str)?;
        let mut st = host_st.st;
        self.apply_vstat_to_stat(&mut st, &new_logical, true, src_node.st_ino);

        Ok(Entry {
            inode: src_node.ino,
            generation: 0,
            attr: st,
            attr_flags: 0,
            attr_timeout: self.attr_timeout,
            entry_timeout: self.entry_timeout,
        })
    }

    pub fn rename(
        &self,
        _ctx: Context,
        olddir: u64,
        oldname: &Name<'_>,
        newdir: u64,
        newname: &Name<'_>,
        flags: u32,
    ) -> io::Result<()> {
        let allowed_flags = libc::RENAME_NOREPLACE | libc::RENAME_EXCHANGE;
        if (flags & !allowed_flags) != 0 {
            return Err(einval());
        }
        if (flags & libc::RENAME_EXCHANGE) != 0 {
            return Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP));
        }

        let oldname_str = oldname
            .to_str()
            .map_err(|_| io::Error::from_raw_os_error(libc::ENOENT))?;
        let newname_str = newname.to_str().map_err(|_| einval())?;
        if is_hidden_name(oldname.to_bytes()) {
            return Err(io::Error::from_raw_os_error(libc::ENOENT));
        }
        if is_hidden_name(newname.to_bytes()) {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }

        let old_parent_node = self.get_inode(olddir)?;
        let new_parent_node = self.get_inode(newdir)?;
        self.ensure_upper(&old_parent_node, false)?;
        if newdir != olddir {
            self.ensure_upper(&new_parent_node, false)?;
        }

        let old_parent_origin = old_parent_node.state.read().unwrap().origin.clone();
        let new_parent_origin = new_parent_node.state.read().unwrap().origin.clone();

        let src = self.resolve_child(&old_parent_origin, oldname_str)?;
        if olddir == newdir && oldname_str == newname_str {
            return Ok(());
        }

        let dst_opt = match self.resolve_child(&new_parent_origin, newname_str) {
            Ok(d) => Some(d),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => None,
            Err(e) => return Err(e),
        };

        if (flags & libc::RENAME_NOREPLACE) != 0 && dst_opt.is_some() {
            return Err(io::Error::from_raw_os_error(libc::EEXIST));
        }

        let old_parent_rel = match &old_parent_origin {
            InodeOrigin::MergedDir { rel_path, .. } => rel_path.clone(),
            _ => return Err(io::Error::from_raw_os_error(libc::ENOTDIR)),
        };
        let new_parent_rel = match &new_parent_origin {
            InodeOrigin::MergedDir { rel_path, .. } => rel_path.clone(),
            _ => return Err(io::Error::from_raw_os_error(libc::ENOTDIR)),
        };

        let old_logical = join_rel(&old_parent_rel, oldname_str);
        let new_logical = join_rel(&new_parent_rel, newname_str);

        let upper_old_parent_fd = open_rel_at(
            self.upper_dir.as_raw_fd(),
            &old_parent_rel,
            libc::O_RDONLY | libc::O_DIRECTORY,
        )?;
        let upper_new_parent_fd = open_rel_at(
            self.upper_dir.as_raw_fd(),
            &new_parent_rel,
            libc::O_RDONLY | libc::O_DIRECTORY,
        )?;

        let old_shadows_lower = self.child_exists_in_lower(&old_parent_origin, oldname_str)?;

        if src.file_type != libc::S_IFDIR {
            // ── Non-directory rename ──
            if let Some(ref dst) = dst_opt {
                if dst.host_key == src.host_key {
                    return Ok(());
                }
                if dst.file_type == libc::S_IFDIR {
                    return Err(io::Error::from_raw_os_error(libc::EISDIR));
                }
            }

            // If source is in lower, copy it up first (preserving resident inode if any).
            if matches!(src.origin, InodeOrigin::LowerFile { .. }) {
                let resident_src = {
                    let tbl = self.inodes.read().unwrap();
                    tbl.by_path
                        .get(&old_logical)
                        .and_then(|id| tbl.by_ino.get(id))
                        .cloned()
                };
                if let Some(node) = resident_src {
                    self.ensure_upper(&node, false)?;
                } else {
                    // Copy-up directly to upper/<old_logical>, then rename atomically below.
                    let tmp_node = Arc::new(OverlayInode {
                        ino: 0,
                        st_ino: src.st_ino,
                        file_type: src.file_type,
                        refcount: AtomicU64::new(1),
                        copy_up_mu: Mutex::new(()),
                        state: RwLock::new(InodeState {
                            origin: src.origin.clone(),
                            logical_path: Some(old_logical.clone()),
                            path_fd: Some(src.path_fd.try_clone()?),
                            host_key: Some(src.host_key),
                            parent_ino: olddir,
                        }),
                    });
                    self.ensure_upper(&tmp_node, false)?;
                }
            }

            if old_shadows_lower {
                create_whiteout_in(upper_old_parent_fd.as_raw_fd(), oldname_str)?;
            }
            rename_child_at(
                upper_old_parent_fd.as_raw_fd(),
                oldname_str,
                upper_new_parent_fd.as_raw_fd(),
                newname_str,
            )?;

            remove_whiteout_in(upper_new_parent_fd.as_raw_fd(), newname_str)?;

            self.vstat.rename_prefix(&old_logical, &new_logical)?;

            // Update resident inode caches.
            self.detach_inode_path(&new_logical);
            self.update_renamed_file_inode(&old_logical, &new_logical, newdir);
            Ok(())
        } else {
            // ── Directory rename (with O(1) Origin Redirect for lower-backed dirs) ──
            let new_needs_opaque = if let Some(ref dst) = dst_opt {
                if dst.file_type != libc::S_IFDIR {
                    return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
                }
                if !self.is_merged_dir_empty(&dst.origin)? {
                    return Err(io::Error::from_raw_os_error(libc::ENOTEMPTY));
                }
                // Remove existing upper dir (may hold hidden whiteouts) so renameat succeeds.
                if let InodeOrigin::MergedDir { in_upper: true, .. } = dst.origin {
                    remove_empty_upper_dir(upper_new_parent_fd.as_raw_fd(), newname_str)?;
                }
                true
            } else {
                let had_wh =
                    child_exists_at(upper_new_parent_fd.as_raw_fd(), &whiteout_name(newname_str))?;
                let dst_in_lower = self.child_exists_in_lower(&new_parent_origin, newname_str)?;
                had_wh || dst_in_lower
            };

            let (src_in_upper, src_has_lower, src_lower_path) = match &src.origin {
                InodeOrigin::MergedDir {
                    in_upper,
                    opaque,
                    lower_path,
                    ..
                } => (*in_upper, !*opaque, lower_path.clone()),
                _ => return Err(io::Error::from_raw_os_error(libc::ENOTDIR)),
            };
            if old_shadows_lower && src_in_upper {
                create_whiteout_in(upper_old_parent_fd.as_raw_fd(), oldname_str)?;
            }

            if src_in_upper {
                rename_child_at(
                    upper_old_parent_fd.as_raw_fd(),
                    oldname_str,
                    upper_new_parent_fd.as_raw_fd(),
                    newname_str,
                )?;
            } else {
                // Lower-only directory being renamed: create destination in upper/.
                mkdir_at(upper_new_parent_fd.as_raw_fd(), newname_str, 0o2770)?;
                // Preserve lower directory vstat onto old_logical before rename_prefix moves it.
                if self.vstat.get_upper(&old_logical).is_none() {
                    if let Some(lst) = self.lower_stat(&src_lower_path)? {
                        let vs = self.effective_lower_vstat(lst.st.st_mode);
                        self.vstat.set_upper(&old_logical, vs)?;
                    }
                }
            }

            remove_whiteout_in(upper_new_parent_fd.as_raw_fd(), newname_str)?;
            if old_shadows_lower && !src_in_upper {
                create_whiteout_in(upper_old_parent_fd.as_raw_fd(), oldname_str)?;
            }

            self.vstat.rename_prefix(&old_logical, &new_logical)?;

            if src_has_lower {
                // Write opaque marker at destination (blocks lower/<new_logical>) AND record
                // Origin Redirect -> src_lower_path in VStatStore!
                let dst_up_fd = open_dir_nofollow(upper_new_parent_fd.as_raw_fd(), newname_str)?;
                create_opaque_marker_in(dst_up_fd.as_raw_fd())?;
                self.vstat.update_upper(&new_logical, |e| {
                    e.opaque = true;
                    e.redirect = Some(src_lower_path.clone());
                })?;
            } else if new_needs_opaque {
                let dst_up_fd = open_dir_nofollow(upper_new_parent_fd.as_raw_fd(), newname_str)?;
                create_opaque_marker_in(dst_up_fd.as_raw_fd())?;
                self.vstat.update_upper(&new_logical, |e| {
                    e.opaque = true;
                    e.redirect = None;
                })?;
            }

            // Update resident inode table for overwritten dst and moved src subtree.
            self.detach_inode_path(&new_logical);
            self.update_renamed_dir_inodes(
                &old_logical,
                &new_logical,
                newdir,
                src_has_lower,
                &src_lower_path,
            );
            Ok(())
        }
    }

    fn detach_inode_path(&self, logical_path: &str) {
        let mut tbl = self.inodes.write().unwrap();
        if let Some(ino) = tbl.by_path.remove(logical_path) {
            let remaining_alias = tbl
                .by_path
                .iter()
                .find(|(_, &v)| v == ino)
                .map(|(k, _)| k.clone());
            if let Some(node) = tbl.by_ino.get(&ino) {
                let mut st = node.state.write().unwrap();
                if st.logical_path.as_deref() == Some(logical_path) {
                    if let Some(other) = remaining_alias {
                        st.logical_path = Some(other.clone());
                        if let InodeOrigin::UpperFile { ref mut rel_path } = st.origin {
                            *rel_path = other;
                        }
                    } else {
                        st.logical_path = None;
                    }
                }
            }
        }
    }

    fn update_renamed_file_inode(&self, old_path: &str, new_path: &str, new_parent_ino: u64) {
        let mut tbl = self.inodes.write().unwrap();
        if let Some(ino) = tbl.by_path.remove(old_path) {
            if let Some(node) = tbl.by_ino.get(&ino) {
                let mut st = node.state.write().unwrap();
                st.logical_path = Some(new_path.to_string());
                st.origin = InodeOrigin::UpperFile {
                    rel_path: new_path.to_string(),
                };
                st.parent_ino = new_parent_ino;
            }
            tbl.by_path.insert(new_path.to_string(), ino);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn update_renamed_dir_inodes(
        &self,
        old_prefix: &str,
        new_prefix: &str,
        new_parent_ino: u64,
        src_has_lower: bool,
        src_lower_path: &str,
    ) {
        let mut tbl = self.inodes.write().unwrap();
        let old_slash = format!("{}/", old_prefix);
        let matching_keys: Vec<String> = tbl
            .by_path
            .keys()
            .filter(|k| k.as_str() == old_prefix || k.starts_with(old_slash.as_str()))
            .cloned()
            .collect();

        let mut moved: Vec<(String, u64)> = Vec::with_capacity(matching_keys.len());
        for old_k in matching_keys {
            if let Some(ino) = tbl.by_path.remove(&old_k) {
                let new_k = if old_k == old_prefix {
                    new_prefix.to_string()
                } else {
                    format!("{}/{}", new_prefix, &old_k[old_slash.len()..])
                };
                if let Some(node) = tbl.by_ino.get(&ino) {
                    let mut st = node.state.write().unwrap();
                    st.logical_path = Some(new_k.clone());
                    if old_k == old_prefix {
                        st.parent_ino = new_parent_ino;
                        if let Ok(new_fd) =
                            open_rel_at(self.upper_dir.as_raw_fd(), new_prefix, libc::O_PATH)
                        {
                            st.path_fd = Some(new_fd);
                        }
                        st.origin = InodeOrigin::MergedDir {
                            rel_path: new_k.clone(),
                            in_upper: true,
                            opaque: !src_has_lower,
                            lower_path: src_lower_path.to_string(),
                        };
                    } else {
                        match &mut st.origin {
                            InodeOrigin::UpperFile { rel_path } => {
                                *rel_path = new_k.clone();
                            }
                            InodeOrigin::MergedDir { rel_path, .. } => {
                                *rel_path = new_k.clone();
                            }
                            InodeOrigin::LowerFile { .. } => {}
                        }
                    }
                }
                moved.push((new_k, ino));
            }
        }
        for (new_k, ino) in moved {
            tbl.by_path.insert(new_k, ino);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn read<W: ZeroCopyWriter>(
        &self,
        _ctx: Context,
        inode: u64,
        handle: u64,
        mut w: W,
        size: u32,
        offset: u64,
        _lock_owner: Option<u64>,
        _flags: u32,
    ) -> io::Result<usize> {
        let h = self.get_handle(inode, handle)?;
        match &h.kind {
            HandleKind::File { file, .. } => {
                let f = file.read().unwrap();
                w.write_from(&f, size as usize, offset)
            }
            HandleKind::Dir { .. } => Err(io::Error::from_raw_os_error(libc::EISDIR)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn write<R: ZeroCopyReader>(
        &self,
        _ctx: Context,
        inode: u64,
        handle: u64,
        mut r: R,
        size: u32,
        offset: u64,
        _lock_owner: Option<u64>,
        _delayed_write: bool,
        kill_priv: bool,
        flags: u32,
    ) -> io::Result<usize> {
        let h = self.get_handle(inode, handle)?;
        let written = match &h.kind {
            HandleKind::File {
                file,
                flags: open_flags,
            } => {
                let f = file.read().unwrap();
                let is_append = (flags as i32 & libc::O_APPEND) != 0
                    || (*open_flags as i32 & libc::O_APPEND) != 0;

                let writev_flags = if is_append {
                    Some(oslib::WritevFlags::RWF_APPEND)
                } else {
                    None
                };

                r.read_to(&f, size as usize, offset, writev_flags)?
            }
            HandleKind::Dir { .. } => return Err(io::Error::from_raw_os_error(libc::EISDIR)),
        };

        // Clear virtual setuid/setgid bits on write if kill_priv requested.
        if kill_priv && written > 0 {
            if let Ok(node) = self.get_inode(inode) {
                if let Some(lp) = node.state.read().unwrap().logical_path.clone() {
                    if let Some(existing) = self.vstat.get_upper(&lp) {
                        if let Some(m) = existing.mode {
                            if (m & (libc::S_ISUID | libc::S_ISGID)) != 0 {
                                self.vstat.update_upper(&lp, |e| {
                                    if let Some(em) = e.mode {
                                        e.mode = Some(em & !(libc::S_ISUID | libc::S_ISGID));
                                    }
                                })?;
                            }
                        }
                    }
                }
            }
        }

        Ok(written)
    }

    pub fn flush(
        &self,
        _ctx: Context,
        inode: u64,
        handle: u64,
        _lock_owner: u64,
    ) -> io::Result<()> {
        let _ = self.get_handle(inode, handle)?;
        Ok(())
    }

    pub fn fsync(&self, _ctx: Context, inode: u64, datasync: bool, handle: u64) -> io::Result<()> {
        self.vstat.sync()?;
        let h = self.get_handle(inode, handle)?;
        match &h.kind {
            HandleKind::File { file, .. } => {
                let f = file.read().unwrap();
                if datasync {
                    f.sync_data()
                } else {
                    f.sync_all()
                }
            }
            HandleKind::Dir { .. } => Ok(()),
        }
    }

    pub fn fallocate(
        &self,
        _ctx: Context,
        inode: u64,
        handle: u64,
        mode: u32,
        offset: u64,
        length: u64,
    ) -> io::Result<()> {
        let h = self.get_handle(inode, handle)?;
        match &h.kind {
            HandleKind::File { file, .. } => {
                let f = file.read().unwrap();
                // SAFETY: valid fd and integer parameters.
                let rc = unsafe {
                    libc::fallocate64(
                        f.as_raw_fd(),
                        mode as libc::c_int,
                        offset as libc::off64_t,
                        length as libc::off64_t,
                    )
                };
                if rc < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            }
            HandleKind::Dir { .. } => Err(io::Error::from_raw_os_error(libc::EBADF)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn release(
        &self,
        _ctx: Context,
        inode: u64,
        _flags: u32,
        handle: u64,
        _flush: bool,
        _flock_release: bool,
        _lock_owner: Option<u64>,
    ) -> io::Result<()> {
        self.get_handle(inode, handle)?;
        self.handles.write().unwrap().remove(&handle);
        Ok(())
    }

    pub fn opendir(
        &self,
        _ctx: Context,
        inode: u64,
        _flags: u32,
    ) -> io::Result<(Option<u64>, OpenOptions)> {
        if inode == self.alias_ino {
            let mut entries = Vec::new();
            for (name, ino) in [
                ("rootfs", self.root_ino),
                ("workspace", statx(&self.workspace, None)?.st.st_ino),
                ("home", statx(&self.home, None)?.st.st_ino),
            ] {
                entries.push(DirSnapshotEntry {
                    ino,
                    offset: entries.len() as u64 + 1,
                    type_: libc::DT_DIR as u32,
                    name: CString::new(name).unwrap(),
                });
            }
            let fh = self.insert_handle(OverlayHandle {
                inode,
                kind: HandleKind::Dir {
                    entries: Arc::new(entries),
                },
            })?;
            return Ok((Some(fh), OpenOptions::empty()));
        }
        let node = self.get_inode(inode)?;
        if node.file_type != libc::S_IFDIR {
            return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
        }
        let (origin, parent_ino, primary_dir) = {
            let st = node.state.read().unwrap();
            let dir_fd = st.path_fd.as_ref().and_then(|f| {
                reopen_fd_through_proc(
                    f,
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                    &self.proc_self_fd,
                )
                .ok()
            });
            (st.origin.clone(), st.parent_ino, dir_fd)
        };
        let entries =
            Arc::new(self.build_merged_dirents(node.st_ino, parent_ino, &origin, primary_dir)?);
        let fh = self.insert_handle(OverlayHandle {
            inode,
            kind: HandleKind::Dir { entries },
        })?;
        // Match PassthroughFs::opendir(): the guest is the sole writer to this mounted
        // overlay-rw volume, so Linux FUSE automatically invalidates cached directory pages
        // on local mutations (create/mkdir/unlink/rmdir/rename/link/symlink/mknod).
        let opts = match self.cache_policy {
            CachePolicy::Never | CachePolicy::Always | CachePolicy::Metadata => {
                OpenOptions::KEEP_CACHE | OpenOptions::CACHE_DIR
            }
            CachePolicy::Auto | CachePolicy::None => OpenOptions::empty(),
        };
        Ok((Some(fh), opts))
    }

    pub fn readdir(
        &self,
        _ctx: Context,
        inode: u64,
        handle: u64,
        _size: u32,
        offset: u64,
    ) -> io::Result<OverlayDirIter> {
        let h = self.get_handle(inode, handle)?;
        match &h.kind {
            HandleKind::Dir { entries } => {
                let start = (offset as usize).min(entries.len());
                Ok(OverlayDirIter {
                    entries: Arc::clone(entries),
                    pos: start,
                })
            }
            HandleKind::File { .. } => Err(io::Error::from_raw_os_error(libc::ENOTDIR)),
        }
    }

    pub fn fsyncdir(
        &self,
        _ctx: Context,
        inode: u64,
        _datasync: bool,
        handle: u64,
    ) -> io::Result<()> {
        let _ = self.get_handle(inode, handle)?;
        self.vstat.sync()
    }

    pub fn releasedir(
        &self,
        _ctx: Context,
        inode: u64,
        _flags: u32,
        handle: u64,
    ) -> io::Result<()> {
        self.get_handle(inode, handle)?;
        self.handles.write().unwrap().remove(&handle);
        Ok(())
    }

    pub fn statfs(&self, _ctx: Context, inode: u64) -> io::Result<libc::statvfs64> {
        if inode != self.alias_ino {
            self.get_inode(inode)?;
        }
        volume_stat(&self.upper_dir)
    }

    pub fn access(&self, ctx: Context, inode: u64, mask: u32) -> io::Result<()> {
        let (st, _) = self.getattr(ctx, inode, None)?;
        if mask == libc::F_OK as u32 {
            return Ok(());
        }
        let mode = st.st_mode;
        if ctx.uid == 0 {
            // Root always passes R_OK / W_OK; X_OK on non-dirs requires at least one exec bit.
            if (mask & libc::X_OK as u32) != 0
                && (mode & libc::S_IFMT) != libc::S_IFDIR
                && (mode & 0o111) == 0
            {
                return Err(io::Error::from_raw_os_error(libc::EACCES));
            }
            return Ok(());
        }

        let shift = if ctx.uid == st.st_uid {
            6
        } else if ctx.gid == st.st_gid {
            3
        } else {
            0
        };
        let perms = (mode >> shift) & 0o7;
        let needed = (if (mask & libc::R_OK as u32) != 0 {
            4
        } else {
            0
        }) | (if (mask & libc::W_OK as u32) != 0 {
            2
        } else {
            0
        }) | (if (mask & libc::X_OK as u32) != 0 {
            1
        } else {
            0
        });

        if (perms & needed) == needed {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(libc::EACCES))
        }
    }

    pub fn lseek(
        &self,
        _ctx: Context,
        inode: u64,
        handle: u64,
        offset: u64,
        whence: u32,
    ) -> io::Result<u64> {
        let h = self.get_handle(inode, handle)?;
        match &h.kind {
            HandleKind::File { file, .. } => {
                let f = file.read().unwrap();
                // SAFETY: valid fd.
                let rc = unsafe {
                    libc::lseek64(
                        f.as_raw_fd(),
                        offset as libc::off64_t,
                        whence as libc::c_int,
                    )
                };
                if rc < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(rc as u64)
            }
            HandleKind::Dir { .. } => Err(io::Error::from_raw_os_error(libc::EISDIR)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn copyfilerange(
        &self,
        _ctx: Context,
        inode_in: u64,
        handle_in: u64,
        offset_in: u64,
        inode_out: u64,
        handle_out: u64,
        offset_out: u64,
        len: u64,
        flags: u64,
    ) -> io::Result<usize> {
        let h_in = self.get_handle(inode_in, handle_in)?;
        let h_out = self.get_handle(inode_out, handle_out)?;
        match (&h_in.kind, &h_out.kind) {
            (HandleKind::File { file: f_in, .. }, HandleKind::File { file: f_out, .. }) => {
                let src = f_in.read().unwrap();
                let dst = f_out.read().unwrap();
                let mut off_in = offset_in as libc::loff_t;
                let mut off_out = offset_out as libc::loff_t;
                // Use raw SYS_copy_file_range (see copy_file_contents for crt-static rationale).
                // SAFETY: valid fds and mutable offset pointers.
                let n = unsafe {
                    libc::syscall(
                        libc::SYS_copy_file_range,
                        src.as_raw_fd(),
                        &mut off_in as *mut libc::loff_t,
                        dst.as_raw_fd(),
                        &mut off_out as *mut libc::loff_t,
                        len as usize,
                        flags as libc::c_uint,
                    )
                };
                if n < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(n as usize)
            }
            _ => Err(io::Error::from_raw_os_error(libc::EBADF)),
        }
    }

    // Xattr operations return EOPNOTSUPP/ENODATA (never ENOSYS, which would permanently disable
    // xattrs on the shared FUSE connection for future flat-mode attachments on the same VM).
    pub fn setxattr(
        &self,
        _ctx: Context,
        inode: u64,
        _name: &Name<'_>,
        _value: &[u8],
        _flags: u32,
        _extra_flags: SetxattrFlags,
    ) -> io::Result<()> {
        let _ = self.get_inode(inode)?;
        Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP))
    }

    pub fn getxattr(
        &self,
        _ctx: Context,
        inode: u64,
        _name: &Name<'_>,
        _size: u32,
    ) -> io::Result<GetxattrReply> {
        let _ = self.get_inode(inode)?;
        Err(io::Error::from_raw_os_error(libc::ENODATA))
    }

    pub fn listxattr(&self, _ctx: Context, inode: u64, size: u32) -> io::Result<ListxattrReply> {
        let _ = self.get_inode(inode)?;
        if size == 0 {
            Ok(ListxattrReply::Count(0))
        } else {
            Ok(ListxattrReply::Names(Vec::new()))
        }
    }

    pub fn removexattr(&self, _ctx: Context, inode: u64, _name: &Name<'_>) -> io::Result<()> {
        let _ = self.get_inode(inode)?;
        Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    struct SliceReader<'a> {
        data: &'a [u8],
        pos: usize,
    }

    impl<'a> ZeroCopyReader for SliceReader<'a> {
        fn read_to(
            &mut self,
            f: &File,
            count: usize,
            off: u64,
            flags: Option<oslib::WritevFlags>,
        ) -> io::Result<usize> {
            let rem = &self.data[self.pos..];
            let n = rem.len().min(count);
            if n == 0 {
                return Ok(0);
            }
            let iov = libc::iovec {
                iov_base: rem.as_ptr() as *mut libc::c_void,
                iov_len: n,
            };
            let wflags = flags.map_or(0, |fl| fl.bits());
            let written =
                unsafe { libc::pwritev2(f.as_raw_fd(), &iov, 1, off as libc::off64_t, wflags) };
            if written < 0 {
                return Err(io::Error::last_os_error());
            }
            self.pos += written as usize;
            Ok(written as usize)
        }
    }

    struct VecWriter {
        out: Vec<u8>,
    }

    impl ZeroCopyWriter for VecWriter {
        fn write_from(&mut self, f: &File, count: usize, off: u64) -> io::Result<usize> {
            let mut buf = vec![0u8; count];
            let iov = libc::iovec {
                iov_base: buf.as_mut_ptr() as *mut libc::c_void,
                iov_len: count,
            };
            let n = unsafe { libc::preadv(f.as_raw_fd(), &iov, 1, off as libc::off64_t) };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            buf.truncate(n as usize);
            self.out.extend_from_slice(&buf);
            Ok(n as usize)
        }
    }

    fn root_ctx() -> Context {
        Context {
            uid: 0,
            gid: 0,
            pid: 1,
        }
    }

    fn user_ctx(uid: u32, gid: u32) -> Context {
        Context { uid, gid, pid: 2 }
    }

    fn cname(s: &str) -> Vec<u8> {
        let mut v = s.as_bytes().to_vec();
        v.push(0);
        v
    }

    struct TestFixture {
        root: PathBuf,
        vol: PathBuf,
        lower_base: PathBuf,
    }

    impl TestFixture {
        fn new(label: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "sandswap-ovl-test-{}-{}-{}",
                label,
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let vol = root.join("vol");
            let lower_base = vol.join("rootfs");
            for p in [
                "rootfs-upper/.work",
                "rootfs-upper/.sandswap-meta",
                "rootfs",
                "workspace",
                "home",
            ] {
                fs::create_dir_all(vol.join(p)).unwrap();
            }
            fs::write(vol.join(".template"), "base").unwrap();
            fs::write(
                vol.join("rootfs-upper/.sandswap-meta/.template"),
                "v1\nbase",
            )
            .unwrap();
            TestFixture {
                root,
                vol,
                lower_base,
            }
        }

        fn config(&self) -> OverlayConfig {
            OverlayConfig {
                volume_dir: self.vol.to_str().unwrap().to_string(),
                cache_policy: CachePolicy::Never,
                entry_timeout: Duration::from_secs(5),
                attr_timeout: Duration::from_secs(5),
            }
        }
        fn open_backend(&self) -> OverlayFsBackend {
            OverlayFsBackend::open_volume(self.config(), false).unwrap()
        }
    }

    impl Drop for TestFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn lookup_whiteout_and_copy_up() {
        let fx = TestFixture::new("cow");
        fs::create_dir_all(fx.lower_base.join("etc")).unwrap();
        fs::write(fx.lower_base.join("etc/base.conf"), b"from-base").unwrap();
        fs::write(fx.lower_base.join("etc/override.conf"), b"base-v1").unwrap();
        fs::write(fx.lower_base.join("etc/removed.conf"), b"gone").unwrap();

        fs::create_dir_all(fx.vol.join("rootfs-upper/etc")).unwrap();
        fs::write(fx.vol.join("rootfs-upper/etc/override.conf"), b"top-v2").unwrap();
        fs::write(fx.vol.join("rootfs-upper/etc/.wh.removed.conf"), b"").unwrap();

        let ovl = fx.open_backend();
        let root_e = ovl.lookup_root(None).unwrap();
        assert_eq!(root_e.inode, ovl.root_ino);

        let etc_n = cname("etc");
        let etc_e = ovl
            .lookup(root_ctx(), ovl.root_ino, &Name::parse(&etc_n).unwrap())
            .unwrap();

        // Whiteout'd file in upper is invisible.
        let rem_n = cname("removed.conf");
        assert_eq!(
            ovl.lookup(root_ctx(), etc_e.inode, &Name::parse(&rem_n).unwrap())
                .err()
                .unwrap()
                .raw_os_error(),
            Some(libc::ENOENT)
        );

        // Hidden whiteout marker itself is invisible.
        let wh_n = cname(".wh.removed.conf");
        assert_eq!(
            ovl.lookup(root_ctx(), etc_e.inode, &Name::parse(&wh_n).unwrap())
                .err()
                .unwrap()
                .raw_os_error(),
            Some(libc::ENOENT)
        );

        // Override resolves to upper.
        let ov_n = cname("override.conf");
        let ov_e = ovl
            .lookup(root_ctx(), etc_e.inode, &Name::parse(&ov_n).unwrap())
            .unwrap();
        let (fh_ro, _) = ovl
            .open(root_ctx(), ov_e.inode, false, libc::O_RDONLY as u32)
            .unwrap();
        let mut w = VecWriter { out: Vec::new() };
        ovl.read(
            root_ctx(),
            ov_e.inode,
            fh_ro.unwrap(),
            &mut w,
            64,
            0,
            None,
            0,
        )
        .unwrap();
        assert_eq!(w.out, b"top-v2");
        ovl.release(
            root_ctx(),
            ov_e.inode,
            0,
            fh_ro.unwrap(),
            false,
            false,
            None,
        )
        .unwrap();

        // Write triggers copy-up into upper/ while keeping lower_base untouched and preserving st_ino!
        let base_n = cname("base.conf");
        let base_e = ovl
            .lookup(root_ctx(), etc_e.inode, &Name::parse(&base_n).unwrap())
            .unwrap();
        let orig_st_ino = base_e.attr.st_ino;

        let (fh_rw, _) = ovl
            .open(
                root_ctx(),
                base_e.inode,
                false,
                (libc::O_RDWR | libc::O_APPEND) as u32,
            )
            .unwrap();
        let mut r = SliceReader {
            data: b"+upper",
            pos: 0,
        };
        ovl.write(
            root_ctx(),
            base_e.inode,
            fh_rw.unwrap(),
            &mut r,
            6,
            0,
            None,
            false,
            false,
            libc::O_APPEND as u32,
        )
        .unwrap();
        let (st_after, _) = ovl.getattr(root_ctx(), base_e.inode, fh_rw).unwrap();
        assert_eq!(st_after.st_ino, orig_st_ino);
        assert_eq!(st_after.st_size, 15);
        ovl.release(
            root_ctx(),
            base_e.inode,
            0,
            fh_rw.unwrap(),
            false,
            false,
            None,
        )
        .unwrap();

        // Lower layer untouched, upper has merged content.
        assert_eq!(
            fs::read(fx.lower_base.join("etc/base.conf")).unwrap(),
            b"from-base"
        );
        assert_eq!(
            fs::read(fx.vol.join("rootfs-upper/etc/base.conf")).unwrap(),
            b"from-base+upper"
        );
    }

    #[test]
    fn vstat_virtual_chown_chmod_and_apt_non_root_uid() {
        let fx = TestFixture::new("vstat");
        fs::create_dir_all(fx.lower_base.join("var/lib/apt")).unwrap();
        fs::write(fx.lower_base.join("var/lib/apt/lists"), b"idx").unwrap();

        let ovl = fx.open_backend();
        ovl.lookup_root(None).unwrap();
        let var = ovl
            .lookup(
                root_ctx(),
                ovl.root_ino,
                &Name::parse(&cname("var")).unwrap(),
            )
            .unwrap();
        let lib = ovl
            .lookup(root_ctx(), var.inode, &Name::parse(&cname("lib")).unwrap())
            .unwrap();
        let apt = ovl
            .lookup(root_ctx(), lib.inode, &Name::parse(&cname("apt")).unwrap())
            .unwrap();

        // Create directory as non-root uid 105 (_apt) and chown/chmod without host CAP_CHOWN!
        let partial = ovl
            .mkdir(
                user_ctx(105, 65534),
                apt.inode,
                &Name::parse(&cname("partial")).unwrap(),
                0o700,
                0o022,
                Extensions::default(),
            )
            .unwrap();
        assert_eq!(partial.attr.st_uid, 105);
        assert_eq!(partial.attr.st_gid, 65534);
        assert_eq!(partial.attr.st_mode & 0o7777, 0o700);

        // setattr chown to 100:0 and mode 0o400 (read-only to guest, still 0660 on host!).
        let mut req_st: libc::stat64 = unsafe { MaybeUninit::zeroed().assume_init() };
        req_st.st_uid = 100;
        req_st.st_gid = 0;
        req_st.st_mode = 0o750;
        let (updated, _) = ovl
            .setattr(
                root_ctx(),
                partial.inode,
                req_st,
                None,
                SetattrValid::UID | SetattrValid::GID | SetattrValid::MODE,
            )
            .unwrap();
        assert_eq!(updated.st_uid, 100);
        assert_eq!(updated.st_gid, 0);
        assert_eq!(updated.st_mode & 0o7777, 0o750);

        // Non-root access check honors virtual VStat!
        assert!(ovl
            .access(user_ctx(100, 0), partial.inode, libc::W_OK as u32)
            .is_ok());
        assert_eq!(
            ovl.access(user_ctx(1000, 1000), partial.inode, libc::R_OK as u32)
                .err()
                .unwrap()
                .raw_os_error(),
            Some(libc::EACCES)
        );
    }

    #[test]
    fn directory_rename_origin_redirect_persists_across_reopen() {
        let fx = TestFixture::new("redir");
        fs::create_dir_all(fx.lower_base.join("old_dir/nested")).unwrap();
        fs::write(
            fx.lower_base.join("old_dir/nested/hello.txt"),
            b"hello-lower",
        )
        .unwrap();
        fs::write(fx.lower_base.join("old_dir/delme.txt"), b"bye").unwrap();

        {
            let ovl = fx.open_backend();
            ovl.lookup_root(None).unwrap();
            let old_e = ovl
                .lookup(
                    root_ctx(),
                    ovl.root_ino,
                    &Name::parse(&cname("old_dir")).unwrap(),
                )
                .unwrap();
            // Delete one child before renaming the directory.
            ovl.unlink(
                root_ctx(),
                old_e.inode,
                &Name::parse(&cname("delme.txt")).unwrap(),
            )
            .unwrap();
            // Rename lower-backed directory old_dir -> new_dir!
            ovl.rename(
                root_ctx(),
                ovl.root_ino,
                &Name::parse(&cname("old_dir")).unwrap(),
                ovl.root_ino,
                &Name::parse(&cname("new_dir")).unwrap(),
                0,
            )
            .unwrap();
            // Recreate empty old_dir — must NOT resurrect old lower files!
            let recreated = ovl
                .mkdir(
                    root_ctx(),
                    ovl.root_ino,
                    &Name::parse(&cname("old_dir")).unwrap(),
                    0o755,
                    0,
                    Extensions::default(),
                )
                .unwrap();
            assert_eq!(
                ovl.lookup(
                    root_ctx(),
                    recreated.inode,
                    &Name::parse(&cname("nested")).unwrap()
                )
                .err()
                .unwrap()
                .raw_os_error(),
                Some(libc::ENOENT)
            );
            ovl.revoke_agent_state();
        }

        // Reopen volume (simulating unmount -> cold remount on another tinyVM).
        let ovl2 = fx.open_backend();
        ovl2.lookup_root(None).unwrap();
        let new_e = ovl2
            .lookup(
                root_ctx(),
                ovl2.root_ino,
                &Name::parse(&cname("new_dir")).unwrap(),
            )
            .unwrap();
        let nested_e = ovl2
            .lookup(
                root_ctx(),
                new_e.inode,
                &Name::parse(&cname("nested")).unwrap(),
            )
            .unwrap();
        let hello_e = ovl2
            .lookup(
                root_ctx(),
                nested_e.inode,
                &Name::parse(&cname("hello.txt")).unwrap(),
            )
            .unwrap();
        let (fh, _) = ovl2
            .open(root_ctx(), hello_e.inode, false, libc::O_RDONLY as u32)
            .unwrap();
        let mut w = VecWriter { out: Vec::new() };
        ovl2.read(
            root_ctx(),
            hello_e.inode,
            fh.unwrap(),
            &mut w,
            64,
            0,
            None,
            0,
        )
        .unwrap();
        assert_eq!(w.out, b"hello-lower");
        ovl2.release(
            root_ctx(),
            hello_e.inode,
            0,
            fh.unwrap(),
            false,
            false,
            None,
        )
        .unwrap();

        // Deleted file stayed deleted inside renamed directory.
        assert_eq!(
            ovl2.lookup(
                root_ctx(),
                new_e.inode,
                &Name::parse(&cname("delme.txt")).unwrap()
            )
            .err()
            .unwrap()
            .raw_os_error(),
            Some(libc::ENOENT)
        );
    }

    #[test]
    fn rmdir_after_deleting_lower_files() {
        let fx = TestFixture::new("rmdir");
        fs::create_dir_all(fx.lower_base.join("d")).unwrap();
        fs::write(fx.lower_base.join("d/a"), b"12345").unwrap();

        let ovl = fx.open_backend();
        ovl.lookup_root(None).unwrap();
        let d_e = ovl
            .lookup(root_ctx(), ovl.root_ino, &Name::parse(&cname("d")).unwrap())
            .unwrap();

        // rmdir fails ENOTEMPTY while lower file 'a' is visible.
        assert_eq!(
            ovl.rmdir(root_ctx(), ovl.root_ino, &Name::parse(&cname("d")).unwrap())
                .err()
                .unwrap()
                .raw_os_error(),
            Some(libc::ENOTEMPTY)
        );

        // Unlink 'a' creates whiteout inside upper/d/, then rmdir cleans hidden whiteout & succeeds!
        ovl.unlink(root_ctx(), d_e.inode, &Name::parse(&cname("a")).unwrap())
            .unwrap();
        ovl.rmdir(root_ctx(), ovl.root_ino, &Name::parse(&cname("d")).unwrap())
            .unwrap();
    }

    #[test]
    fn cross_layer_hardlink_and_tripwire() {
        let fx = TestFixture::new("hardlink");
        fs::write(fx.lower_base.join("orig.txt"), b"shared-data").unwrap();

        let ovl = fx.open_backend();
        ovl.lookup_root(None).unwrap();
        let orig_e = ovl
            .lookup(
                root_ctx(),
                ovl.root_ino,
                &Name::parse(&cname("orig.txt")).unwrap(),
            )
            .unwrap();

        // Cross-layer link triggers copy-up and creates real upper hardlink sharing same nodeid.
        let link_e = ovl
            .link(
                root_ctx(),
                orig_e.inode,
                ovl.root_ino,
                &Name::parse(&cname("link.txt")).unwrap(),
            )
            .unwrap();
        assert_eq!(link_e.inode, orig_e.inode);
        assert_eq!(link_e.attr.st_nlink, 2);

        let mut attr = link_e.attr;
        attr.st_mode = 0o640;
        ovl.setattr(root_ctx(), link_e.inode, attr, None, SetattrValid::MODE)
            .unwrap();
        assert_eq!(ovl.vstat.get_upper("link.txt").unwrap().mode, Some(0o640));

        // Tripwire sees active inode refs.
        let (h, refs) = ovl.agent_reference_count();
        assert_eq!(h, 0);
        assert!(refs >= 2);

        // Revoke clears everything cleanly.
        ovl.revoke_agent_state();
        assert_eq!(ovl.agent_reference_count(), (0, 0));
        drop(ovl);
        let reopened = fx.open_backend();
        for name in ["link.txt", "orig.txt"] {
            assert_eq!(reopened.vstat.get_upper(name).unwrap().mode, Some(0o640));
        }
    }

    #[test]
    fn require_mounted_lower_matching_stamp_and_real_control_dirs() {
        let fx = TestFixture::new("activation");
        assert!(OverlayFsBackend::new(fx.config()).is_err());
        let upper = fx.vol.join("rootfs-upper");
        let stamp = upper.join(".sandswap-meta/.template");
        fs::write(&stamp, "v1\nold").unwrap();
        assert!(OverlayFsBackend::open_volume(fx.config(), false).is_err());
        fs::write(&stamp, "v1\nbase").unwrap();
        fs::remove_dir(upper.join(".work")).unwrap();
        std::os::unix::fs::symlink(&fx.lower_base, upper.join(".work")).unwrap();
        assert!(OverlayFsBackend::open_volume(fx.config(), false).is_err());
    }

    #[test]
    fn controls_are_private_and_stale_ids_never_rebind() {
        let fx = TestFixture::new("revoke");
        let sentinel = fx.lower_base.join("sentinel");
        fs::write(&sentinel, "untouched").unwrap();
        let staged = fx.vol.join("rootfs-upper/.work/cu_abandoned");
        std::os::unix::fs::symlink(&sentinel, &staged).unwrap();
        let old = fx.open_backend();
        assert!(!staged.exists());
        assert_eq!(fs::read_to_string(sentinel).unwrap(), "untouched");
        let ino = old.lookup_root(None).unwrap().inode;
        for name in [".work", ".sandswap-meta", ".wh.x"] {
            let bytes = cname(name);
            let key = Name::parse(&bytes).unwrap();
            assert!(old.lookup(root_ctx(), ino, &key).is_err());
            assert!(old.unlink(root_ctx(), ino, &key).is_err());
            assert!(old.rmdir(root_ctx(), ino, &key).is_err());
        }
        let fh = old.opendir(root_ctx(), ino, 0).unwrap().0.unwrap();
        old.revoke_agent_state();
        let new = fx.open_backend();
        let id = new.lookup_root(None).unwrap().inode;
        let handle = new.opendir(root_ctx(), id, 0).unwrap().0.unwrap();
        assert_ne!(ino, id);
        assert_ne!(fh, handle);
        assert!(new.getattr(root_ctx(), ino, None).is_err());
        assert!(new.readdir(root_ctx(), id, fh, 1024, 0).is_err());
        new.forget(root_ctx(), ino, 1);
        assert!(new.releasedir(root_ctx(), ino, 0, handle).is_err());
        assert_eq!(new.agent_reference_count(), (1, 1));
    }
}
