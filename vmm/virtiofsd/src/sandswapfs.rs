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
//! * Upper metadata is untrusted input; COW header, bitmap, page and blob
//!   CRC/format errors fail closed.
//! * Ownership/mode/xattrs are virtual (0:0 default); host files stay owned
//!   by the FUSE daemon and never receive guest SUID/SGID bits.

use std::collections::{HashMap, HashSet};
use std::convert::{TryFrom, TryInto};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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
// Use the already reserved TMP_PREFIX so an upgrade cannot hide a guest file.
const META_PENDING_NAME: &[u8] = b".sandswap-tmp-meta-pending";
#[path = "sandswapfs_cow.rs"]
mod cow;

const META_HDR_FLAG_REDIRECTS: u32 = 1;
const STAMP_NAME: &[u8] = b".sandswap-template";
const OPAQUE_NAME: &[u8] = b".sandswap-opaque";
const WH_PREFIX: &[u8] = b".wh.";
const TMP_PREFIX: &[u8] = b".sandswap-tmp-";
/// A toolchain, SDK, two Linux trees and build output measured 222,062
/// live paths and 14.46 MiB of encoded entries. Bound both independently.
/// The small page directory is accounted for separately.
const MAX_SNAPSHOT_BYTES: u64 = 64 << 20;
const MAX_META_ENTRIES: usize = 524_288;
const MAX_XATTR_NAME: usize = 255;
const MAX_XATTR_VALUE: usize = 64 << 10;
/// Aggregate cap over virtual xattrs and masked-lower-xattr names, including
/// their encoded name/value bytes and length prefixes.
const MAX_XATTR_BYTES: usize = 4 << 20;
const MAX_PATH_LEN: usize = 4096;
const MAX_META_RAW_BYTES: usize = 1 + 12 + 4 + MAX_PATH_LEN;
const MAX_OVERLAY_INODES: usize = 65_536;
const MAX_OVERLAY_HANDLES: usize = 65_536;
// One directory snapshot per handle is bounded, and all open directory
// snapshots share one entry budget (the metadata path cap).
const MAX_OVERLAY_DIR_ENTRIES: usize = 524_288;
const MAX_OVERLAY_OPEN_DIR_ENTRIES: usize = 524_288;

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
        || name.starts_with(b".stamp.tmp-")
}

const HARDLINK_XATTR: &[u8] = b"trusted.sandswap.__hardlinks";

fn is_internal_xattr_name(name: &[u8]) -> bool {
    name == HARDLINK_XATTR
}

fn is_acl_xattr_name(name: &[u8]) -> bool {
    name == b"system.posix_acl_access" || name == b"system.posix_acl_default"
}

fn encode_hardlink_paths(paths: &[Vec<u8>]) -> io::Result<Vec<u8>> {
    let mut sorted = paths.to_vec();
    sorted.sort();
    sorted.dedup();
    if sorted.is_empty() {
        return Err(einval());
    }
    let mut out = Vec::new();
    for path in &sorted {
        if path.is_empty() || !valid_meta_path(path) {
            return Err(invalid_meta("invalid hardlink path"));
        }
        let len = u32::try_from(path.len()).map_err(|_| einval())?;
        if out.len().saturating_add(4).saturating_add(path.len()) > MAX_XATTR_VALUE {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(path);
    }
    Ok(out)
}

fn decode_hardlink_paths(raw: &[u8]) -> io::Result<Vec<Vec<u8>>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut off = 0usize;
    while off < raw.len() {
        let end = off.checked_add(4).ok_or_else(|| invalid_meta("hardlink list overflow"))?;
        let len_bytes = raw
            .get(off..end)
            .ok_or_else(|| invalid_meta("truncated hardlink list"))?;
        let len = u32::from_le_bytes(len_bytes.try_into().unwrap()) as usize;
        off = end;
        if len == 0 {
            return Err(invalid_meta("empty hardlink path"));
        }
        let end = off.checked_add(len).ok_or_else(|| invalid_meta("hardlink list overflow"))?;
        let path = raw
            .get(off..end)
            .ok_or_else(|| invalid_meta("truncated hardlink path"))?;
        if !valid_meta_path(path)
            || out.last().is_some_and(|prev| prev.as_slice() >= path)
        {
            return Err(invalid_meta("invalid or unsorted hardlink list"));
        }
        out.push(path.to_vec());
        off = end;
    }
    if out.is_empty() {
        return Err(invalid_meta("empty hardlink list"));
    }
    Ok(out)
}

/// Entries at the volume root that are storage-plane state, not guest
/// content. Keep lookup, mutation denial, and directory filtering aligned.
fn is_hidden_volume_entry(name: &[u8]) -> bool {
    is_internal_name(name)
        || name == b"rootfs-upper"
        || name.starts_with(b".rootfs-upper")
        || name.starts_with(b"..rootfs-upper")
        || name == b".template"
        || name.starts_with(b".template.tmp-")
        || name == b".provisioning"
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

// Host open flags that are enforced at the FUSE layer instead (O_APPEND is
// applied per write with RWF_APPEND; O_NOATIME/O_DIRECT would fail or bypass
// the shared host policy on template files).
fn host_open_flags(flags: u32) -> i32 {
    flags as i32
        & !(libc::O_APPEND | libc::O_NOATIME | libc::O_DIRECT)
}

// Deep paths walk directory fds component by component so a hidden sibling
// (`.wh.<name>`, `.sandswap-opaque`, temp files) or an over-long redirect can
// never push a single host pathname past PATH_MAX.
const FAST_OPEN_PATH_MAX: usize = 2048;

fn open_in_root_walk(root: &File, rel: &[u8], flags: i32, mode: Option<u32>) -> io::Result<File> {
    let open_at = |dir: &File, name: &CStr, flags: i32, mode: Option<u32>| -> io::Result<File> {
        let fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                name.as_ptr(),
                flags,
                mode.unwrap_or(0) as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { File::from_raw_fd(fd) })
    };
    let flags = flags | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    if rel.is_empty() {
        let dot = CString::new(".").map_err(|_| einval())?;
        return open_at(root, &dot, flags, mode);
    }
    let comps: Vec<&[u8]> = rel.split(|&b| b == b'/').collect();
    if comps
        .iter()
        .any(|c| c.is_empty() || *c == b"." || *c == b"..")
    {
        return Err(einval());
    }
    let mut dir = root.try_clone()?;
    for comp in &comps[..comps.len() - 1] {
        let c = CString::new(*comp).map_err(|_| einval())?;
        dir = open_at(
            &dir,
            &c,
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            None,
        )?;
    }
    let name = CString::new(*comps.last().unwrap()).map_err(|_| einval())?;
    open_at(&dir, &name, flags, mode)
}

fn open_in_root(root: &File, rel: &[u8], flags: i32, mode: Option<u32>) -> io::Result<File> {
    let flags = (flags & !FMODE_EXEC_FLAG) | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    if rel.len() > FAST_OPEN_PATH_MAX {
        return open_in_root_walk(root, rel, flags, mode);
    }
    let c = cpath(rel)?;
    let fd = oslib::do_open_relative_to(root, &c, flags, mode)?;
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

fn stat_times(st: &libc::stat64) -> [libc::timespec; 2] {
    [
        libc::timespec {
            tv_sec: st.st_atime,
            tv_nsec: st.st_atime_nsec as i64,
        },
        libc::timespec {
            tv_sec: st.st_mtime,
            tv_nsec: st.st_mtime_nsec as i64,
        },
    ]
}

fn set_times_at(root: &File, rel: &[u8], tv: &[libc::timespec; 2]) -> io::Result<()> {
    if rel.is_empty() {
        let dir = open_in_root(root, b"", libc::O_RDONLY | libc::O_DIRECTORY, None)?;
        if unsafe { libc::futimens(dir.as_raw_fd(), tv.as_ptr()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        return Ok(());
    }
    let (dir, name) = open_parent(root, rel)?;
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
    Ok(())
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

fn rename_no_replace(root: &File, old: &[u8], new: &[u8]) -> io::Result<()> {
    rename_at(root, old, new, libc::RENAME_NOREPLACE).or_else(|e| match e.raw_os_error() {
        Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP) => {
            rename_no_replace_fallback(root, old, new)
        }
        _ => Err(e),
    })
}

// Some NFS mounts reject RENAME_NOREPLACE. The overlay lock serializes
// writers to this upper, including the directory check and rename below.
fn rename_no_replace_fallback(root: &File, old: &[u8], new: &[u8]) -> io::Result<()> {
    if stat_at(root, old)?.st_mode & libc::S_IFMT == libc::S_IFDIR {
        return match stat_at(root, new) {
            Ok(_) => Err(io::Error::from_raw_os_error(libc::EEXIST)),
            Err(e) if err_is(&e, libc::ENOENT) => rename_at(root, old, new, 0),
            Err(e) => Err(e),
        };
    }

    link_at(root, old, root, new)?;
    if let Err(e) = unlink_at(root, old, 0) {
        // A lost reply can leave new as the only link. Keep it and let
        // with_meta block reuse instead of deleting the last copy.
        if uncertain_publication(&e) || err_is(&e, libc::ENOENT) {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        require_rollback(unlink_at(root, new, 0))?;
        return Err(e);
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
        if out.len() >= MAX_OVERLAY_DIR_ENTRIES {
            unsafe {
                libc::closedir(dp);
            }
            return Err(io::Error::from_raw_os_error(libc::ENOMEM));
        }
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

fn lower_absent_error(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::ENOENT)
            | Some(libc::ENOTDIR)
            | Some(libc::EACCES)
            | Some(libc::EPERM)
            | Some(libc::ELOOP)
            | Some(libc::EOPNOTSUPP)
    )
}

#[cfg(test)]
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
    hardlinked: Option<bool>,
    deleted: bool,
    lookup: u64,
    /// Metadata snapshot taken when the inode is unlinked. An open fd to a
    /// deleted file must keep seeing the old owner/mode/st_ino even after a
    /// same-name file is recreated (which allocates a fresh nodeid).
    saved: Option<(MetaFields, u64)>,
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
    open_dir_entries: usize,
    meta: cow::CowMetaStore,
    /// Identity and timestamps captured when the backend opened its metadata
    /// file, verified again at activation to reject a stale preparation.
    prepared_meta: std::fs::Metadata,
    #[cfg(test)]
    inode_cap: usize,
    #[cfg(test)]
    handle_cap: usize,
    #[cfg(test)]
    dir_entry_cap: usize,
    #[cfg(test)]
    open_dir_entry_cap: usize,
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

    fn volume_root_inode(&self, inode: u64) -> bool {
        if !self.overlay_active.load(Ordering::Acquire) {
            return false;
        }
        let vr = self.volume_root_ino.load(Ordering::Acquire);
        vr != 0 && inode == vr
    }

    /// Deny mutations at the volume root while the overlay backend is active:
    /// the guest reaches rootfs/workspace/home through their own inodes, so
    /// only a chroot escape can attempt these, and its control-plane state
    /// (`rootfs-upper`, template markers, stashes) must stay unreachable.
    fn volume_control_denied(&self, parent: u64, _name: &Name<'_>) -> bool {
        self.volume_root_inode(parent)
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

        let meta = cow::CowMetaStore::open(&upper)?;
        let prepared_meta = meta.meta_stat()?;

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
                hardlinked: None,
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
            open_dir_entries: 0,
            meta,
            prepared_meta,
            #[cfg(test)]
            inode_cap: MAX_OVERLAY_INODES,
            #[cfg(test)]
            handle_cap: MAX_OVERLAY_HANDLES,
            #[cfg(test)]
            dir_entry_cap: MAX_OVERLAY_DIR_ENTRIES,
            #[cfg(test)]
            open_dir_entry_cap: MAX_OVERLAY_OPEN_DIR_ENTRIES,
        };
        // Activation is read-only for metadata: existing COW headers and
        // pages are served as-is, and an empty file gets its first commit
        // lazily on the first metadata mutation.
        Ok(ov)
    }

    fn from_volume_dir_verified(volume_dir: &Path) -> io::Result<Overlay> {
        let ov = Self::from_volume_dir(volume_dir)?;
        verify_lower_ro_overlay(&ov.lower)?;
        Ok(ov)
    }

    #[cfg(test)]
    fn set_caps_for_test(
        &mut self,
        inodes: usize,
        handles: usize,
        dir_entries: usize,
        open_dir_entries: usize,
    ) {
        self.inode_cap = inodes;
        self.handle_cap = handles;
        self.dir_entry_cap = dir_entries;
        self.open_dir_entry_cap = open_dir_entries;
    }

    fn open_dir_entry_cap(&self) -> usize {
        #[cfg(test)]
        return self.open_dir_entry_cap;
        #[cfg(not(test))]
        MAX_OVERLAY_OPEN_DIR_ENTRIES
    }

    fn inode_cap(&self) -> usize {
        #[cfg(test)]
        return self.inode_cap;
        #[cfg(not(test))]
        MAX_OVERLAY_INODES
    }

    fn handle_cap(&self) -> usize {
        #[cfg(test)]
        return self.handle_cap;
        #[cfg(not(test))]
        MAX_OVERLAY_HANDLES
    }

    fn dir_entry_cap(&self) -> usize {
        #[cfg(test)]
        return self.dir_entry_cap;
        #[cfg(not(test))]
        MAX_OVERLAY_DIR_ENTRIES
    }

    fn insert_file_handle(&mut self, inode: u64, file: File, upper: bool) -> io::Result<u64> {
        if self.handles.len() >= self.handle_cap() {
            return Err(io::Error::from_raw_os_error(libc::EMFILE));
        }
        let local = alloc_ovl_handle_local();
        self.handles
            .insert(local, OHandle::File { file, inode, upper });
        Ok(local)
    }

    fn insert_dir_handle(
        &mut self,
        inode: u64,
        entries: Vec<OwnedDirEntry>,
    ) -> io::Result<u64> {
        if self.handles.len() >= self.handle_cap() {
            return Err(io::Error::from_raw_os_error(libc::EMFILE));
        }
        if entries.len() > self.dir_entry_cap()
            || self
                .open_dir_entries
                .checked_add(entries.len())
                .map_or(true, |total| total > self.open_dir_entry_cap())
        {
            return Err(io::Error::from_raw_os_error(libc::ENOMEM));
        }
        let local = alloc_ovl_handle_local();
        self.open_dir_entries += entries.len();
        self.handles.insert(
            local,
            OHandle::Dir {
                entries: Arc::new(entries),
                inode,
            },
        );
        Ok(local)
    }

    fn remove_handle(&mut self, handle: u64, inode: u64) -> io::Result<()> {
        let matches = match self.handles.get(&handle) {
            Some(OHandle::File { inode: h_inode, .. })
            | Some(OHandle::Dir { inode: h_inode, .. }) => *h_inode == inode,
            None => true,
        };
        if !matches {
            return Err(io::Error::from_raw_os_error(libc::EBADF));
        }
        if let Some(OHandle::Dir { entries, .. }) = self.handles.remove(&handle) {
            self.open_dir_entries = self.open_dir_entries.saturating_sub(entries.len());
        }
        Ok(())
    }

    fn root_entry(&mut self) -> io::Result<Entry> {
        let id = self.root_id;
        let mut attr = stat_at(&self.upper, b"")?;
        if let Some(lower) = self
            .lower_stat(b"")?
            .filter(|lower| lower.st_mode & libc::S_IFMT == libc::S_IFDIR)
        {
            attr.st_mode = lower.st_mode;
        }
        self.present(&mut attr, b"")?;
        self.bump_lookup(id)?;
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
        if self.inodes.len() >= self.inode_cap() {
            return Err(io::Error::from_raw_os_error(libc::EMFILE));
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
                hardlinked: None,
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
        if let Some(handle) = handle {
            return match self.handles.get(&handle) {
                Some(OHandle::File {
                    file,
                    inode: id,
                    upper,
                }) if *id == inode => Ok((file, *upper)),
                _ => Err(io::Error::from_raw_os_error(libc::EBADF)),
            };
        }
        // fchmod/fstat on an open-but-unlinked fd may reach FUSE without an
        // fh; any remaining handle to this exact inode identifies the file.
        self.handles
            .values()
            .find_map(|h| match h {
                OHandle::File {
                    file,
                    inode: id,
                    upper,
                } if *id == inode => Some((file, *upper)),
                _ => None,
            })
            .ok_or_else(enoent)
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
        // between lookup and readdir. Hard links keep per-path st_ino values
        // and a rename changes it.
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
        let ov = if ino.deleted {
            ino.saved.as_ref().map(|(o, _)| o.clone())
        } else {
            self.meta.get_meta(&ino.rel)?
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

    fn inode_hardlinked(&mut self, inode: u64, rel: &[u8]) -> io::Result<bool> {
        if let Some(value) = self.inodes.get(&inode).and_then(|ino| ino.hardlinked) {
            return Ok(value);
        }
        let value = self.meta.get_hardlink_aliases(rel)?.is_some();
        if let Some(ino) = self.inodes.get_mut(&inode) {
            ino.hardlinked = Some(value);
        }
        Ok(value)
    }

    fn hardlink_peers(&self, rel: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        let mut peers = self
            .meta
            .get_hardlink_aliases(rel)?
            .unwrap_or_else(|| vec![rel.to_vec()]);
        if !peers.iter().any(|p| p.as_slice() == rel) {
            peers.push(rel.to_vec());
        }
        peers.sort();
        peers.dedup();
        Ok(peers)
    }

    #[cfg(test)]
    fn record_override(
        &mut self,
        rel: &[u8],
        mut f: impl FnMut(&mut MetaFields),
    ) -> io::Result<()> {
        let peers = self.hardlink_peers(rel)?;
        if peers.len() == 1 {
            self.meta.update_meta_fields(rel, f)
        } else {
            self.meta.update_meta_fields_with(&peers, f)
        }
    }

    #[cfg(test)]
    fn record_xattr_set(&mut self, rel: &[u8], name: &[u8], value: &[u8]) -> io::Result<()> {
        if !valid_meta_xattr_name(name) || value.len() > MAX_XATTR_VALUE {
            return Err(io::Error::from_raw_os_error(libc::E2BIG));
        }
        let peers = self.hardlink_peers(rel)?;
        let op = XattrOp::Set(name.to_vec(), value.to_vec());
        self.meta.update_xattr_paths(&peers, &op)
    }

    #[cfg(test)]
    fn record_xattr_removed(&mut self, rel: &[u8], name: &[u8]) -> io::Result<()> {
        if !valid_meta_xattr_name(name) {
            return Err(io::Error::from_raw_os_error(libc::E2BIG));
        }
        let peers = self.hardlink_peers(rel)?;
        let op = XattrOp::Mask(name.to_vec());
        self.meta.update_xattr_paths(&peers, &op)
    }

    #[cfg(test)]
    fn record_xattr_forgotten(&mut self, rel: &[u8], name: &[u8]) -> io::Result<()> {
        if !valid_meta_xattr_name(name) {
            return Err(io::Error::from_raw_os_error(libc::E2BIG));
        }
        let peers = self.hardlink_peers(rel)?;
        let op = XattrOp::Forget(name.to_vec());
        self.meta.update_xattr_paths(&peers, &op)
    }

    fn check_meta(&self) -> io::Result<()> {
        self.meta.check_health()
    }

    // Preparation runs outside the filter lock. Check both the directory
    // entry and the version we decoded, including a same-inode metadata
    // commit on another activation.
    fn verify_prepared_meta(&self, volume_dir: &Path) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        cow::CowMetaStore::verify_clean_upper(&self.upper)?;
        let upper = self.upper.metadata()?;
        let current = std::fs::symlink_metadata(volume_dir.join("rootfs-upper"))?;
        let named = stat_at(&self.upper, META_NAME)?;
        let fd = self.meta.meta_stat()?;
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

    /// Apply one metadata edit and one host namespace operation as a unit.
    /// The edit is priced and staged in memory first; a failed edit or a
    /// refused host operation rolls it back, while a successful host
    /// operation commits the staged metadata for background persistence.
    fn with_meta<T>(
        &mut self,
        edit: impl FnOnce(&mut cow::CowMetaStore) -> io::Result<()>,
        op: impl FnOnce(&File) -> io::Result<T>,
    ) -> io::Result<T> {
        self.check_meta()?;
        self.meta.begin_tx()?;
        if let Err(e) = edit(&mut self.meta) {
            self.meta.rollback_tx();
            return Err(e);
        }
        let new_guard = match self.meta.guard_publication() {
            Ok(created) => created,
            Err(e) => {
                self.meta.rollback_tx();
                self.meta.record_sync_error(&e);
                return Err(e);
            }
        };
        match op(&self.upper) {
            Ok(value) => {
                self.meta.commit_tx()?;
                Ok(value)
            }
            Err(e) => {
                self.meta.rollback_tx();
                if uncertain_publication(&e) {
                    self.meta.publication_failed(&e)?;
                } else if new_guard {
                    self.meta.remove_publication_guard()?;
                }
                Err(e)
            }
        }
    }

    fn apply_fields(meta: &mut cow::CowMetaStore, rel: &[u8], fields: MetaFields) -> io::Result<()> {
        if fields.uid.is_none()
            && fields.gid.is_none()
            && fields.mode.is_none()
            && fields.redirect.is_none()
        {
            return Ok(());
        }
        meta.update_meta_fields(rel, |f| {
            if fields.uid.is_some() {
                f.uid = fields.uid;
            }
            if fields.gid.is_some() {
                f.gid = fields.gid;
            }
            if fields.mode.is_some() {
                f.mode = fields.mode;
            }
            if fields.redirect.is_some() {
                f.redirect = fields.redirect;
            }
        })
    }

    /// Set the creator and the guest-visible mode together, including when
    /// host group access must be wider than the guest requested.
    fn create_fields(mode: Option<u32>, uid: u32, gid: u32) -> MetaFields {
        let mut fields = MetaFields {
            mode,
            ..Default::default()
        };
        if uid != 0 || gid != 0 {
            fields.uid = Some(uid);
            fields.gid = Some(gid);
        }
        fields
    }

    fn copy_mode(&self, rel: &[u8], shown: u32, host: u32) -> io::Result<Option<u32>> {
        Ok(
            (shown != host & 0o7777
                && !self.meta.get_meta(rel)?.is_some_and(|o| o.mode.is_some()))
                .then_some(shown),
        )
    }

    #[cfg(test)]
    fn compact_meta(&mut self) -> io::Result<()> {
        self.meta.compact()
    }

    fn sync_meta(&mut self) -> io::Result<()> {
        self.meta.sync_meta()
    }

    fn prepare_fsyncdir(&mut self, inode: u64) -> io::Result<(Option<File>, u64)> {
        let ino = self.live_inode(inode)?.clone();
        if ino.kind != libc::S_IFDIR {
            return Err(enotdir());
        }
        let dir = match open_in_root(
            &self.upper,
            &ino.rel,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            None,
        ) {
            Ok(dir) => Some(dir),
            Err(e) if err_is(&e, libc::ENOENT) && !ino.in_upper => None,
            Err(e) => return Err(e),
        };
        Ok((dir, self.meta.sync_target()))
    }

    fn finish_meta(&mut self) -> io::Result<()> {
        // Clean leases need no remote sync; a previously detected error still
        // disqualifies this activation.
        if self.meta.has_pending_work() {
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
    #[cfg(test)]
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
        match open_in_root(
            &self.lower,
            &lower_rel,
            libc::O_RDONLY | libc::O_NONBLOCK,
            None,
        ) {
            Ok(f) => Ok(xattr_len(f.as_raw_fd(), name).is_some()),
            Err(e) if lower_absent_error(&e) => Ok(false),
            Err(e) => Err(e),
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
        if is_internal_xattr_name(name) {
            return Err(enodata());
        }
        match self.meta.xattr_state(&ino.rel, name)? {
            XattrState::Present(_) => {
                if let Some(v) = self.meta.get_xattr(&ino.rel, name)? {
                    return reply_xattr(&v, size);
                }
            }
            XattrState::Masked => return Err(enodata()),
            XattrState::Absent => {}
        }
        if ino.in_lower {
            let lower_rel = self.lower_path(&ino.rel)?;
            match open_in_root(
                &self.lower,
                &lower_rel,
                libc::O_RDONLY | libc::O_NONBLOCK,
                None,
            ) {
                Ok(f) => match fd_get_xattr(f.as_raw_fd(), name, size) {
                    Ok(r) => return Ok(r),
                    Err(e) if err_is(&e, libc::ENODATA) => {}
                    Err(e) => return Err(e),
                },
                Err(e) if lower_absent_error(&e) => {}
                Err(e) => return Err(e),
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
            match open_in_root(
                &self.lower,
                &lower_rel,
                libc::O_RDONLY | libc::O_NONBLOCK,
                None,
            ) {
                Ok(f) => match fd_list_xattrs(f.as_raw_fd()) {
                    Ok(list) => {
                        names.extend(list.into_iter().filter(|n| !is_internal_xattr_name(n)))
                    }
                    Err(e) if lower_absent_error(&e) => {}
                    Err(e) => return Err(e),
                },
                Err(e) if lower_absent_error(&e) => {}
                Err(e) => return Err(e),
            }
        }
        let (present, removed) = self.meta.list_xattrs(&ino.rel)?;
        names.extend(present.into_iter().filter(|n| !is_internal_xattr_name(n)));
        for n in removed {
            names.remove(&n);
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
        if is_internal_xattr_name(name) || is_acl_xattr_name(name) {
            return Err(eopnotsupp());
        }
        if !valid_meta_xattr_name(name) || value.len() > MAX_XATTR_VALUE {
            return Err(io::Error::from_raw_os_error(libc::E2BIG));
        }
        let state = self.meta.xattr_state(&ino.rel, name)?;
        let masked = matches!(state, XattrState::Masked);
        let virt = matches!(state, XattrState::Present(_));
        let exists =
            virt || (!masked && ino.in_lower && self.lower_xattr_exists(&ino.rel, name)?);
        if flags & XATTR_CREATE != 0 && exists {
            return Err(io::Error::from_raw_os_error(libc::EEXIST));
        }
        if flags & XATTR_REPLACE != 0 && !exists {
            return Err(enodata());
        }
        let peers = if self.inode_hardlinked(inode, &ino.rel)? {
            self.hardlink_peers(&ino.rel)?
        } else {
            vec![ino.rel.clone()]
        };
        let op = XattrOp::Set(name.to_vec(), value.to_vec());
        self.meta.update_xattr_paths(&peers, &op)
    }

    fn xattr_remove(&mut self, inode: u64, name: &[u8]) -> io::Result<()> {
        let ino = self.inode(inode)?.clone();
        if ino.deleted {
            return Err(enoent());
        }
        if ino.kind == libc::S_IFLNK {
            return Err(eopnotsupp());
        }
        if is_internal_xattr_name(name) || is_acl_xattr_name(name) {
            return Err(eopnotsupp());
        }
        if !valid_meta_xattr_name(name) {
            return Err(io::Error::from_raw_os_error(libc::E2BIG));
        }
        let state = self.meta.xattr_state(&ino.rel, name)?;
        let masked = matches!(state, XattrState::Masked);
        let virt = matches!(state, XattrState::Present(_));
        let lower = !masked && ino.in_lower && self.lower_xattr_exists(&ino.rel, name)?;
        if !virt && !lower {
            return Err(enodata());
        }
        let peers = if self.inode_hardlinked(inode, &ino.rel)? {
            self.hardlink_peers(&ino.rel)?
        } else {
            vec![ino.rel.clone()]
        };
        let op = if lower {
            XattrOp::Mask(name.to_vec())
        } else {
            XattrOp::Forget(name.to_vec())
        };
        self.meta.update_xattr_paths(&peers, &op)
    }

    fn upper_stat(&self, rel: &[u8]) -> io::Result<Option<libc::stat64>> {
        match stat_at(&self.upper, rel) {
            Ok(st) => Ok(Some(st)),
            Err(e) if err_is(&e, libc::ENOENT) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn has_whiteout(&self, parent_rel: &[u8], name: &[u8]) -> io::Result<bool> {
        let mut wh = Vec::with_capacity(WH_PREFIX.len() + name.len());
        wh.extend_from_slice(WH_PREFIX);
        wh.extend_from_slice(name);
        let rel = join_rel(parent_rel, &wh);
        Ok(self.upper_stat(&rel)?.is_some())
    }

    /// Merged-view existence check that does NOT allocate/increment an
    /// inode: used by the create/mkdir/symlink/mknod/link/rename refusals.
    fn exists_merged(&self, parent_rel: &[u8], name: &[u8]) -> io::Result<bool> {
        let rel = join_rel(parent_rel, name);
        if self.upper_stat(&rel)?.is_some() {
            return Ok(true);
        }
        Ok(self.visible_lower(parent_rel, name)?.is_some())
    }

    fn is_opaque(&self, rel: &[u8]) -> io::Result<bool> {
        let p = join_rel(rel, OPAQUE_NAME);
        Ok(self.upper_stat(&p)?.is_some())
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
        if self.is_opaque(parent)? || self.has_whiteout(parent, name)? {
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
        if self.has_whiteout(parent, name)? {
            return Ok(None);
        }
        let path = match self.meta.get_redirect(rel)? {
            Some(origin) => origin,
            None if self.is_opaque(parent)? => return Ok(None),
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
        let up = self.upper_stat(&rel)?;
        let upper_dir = up.is_some_and(|st| st.st_mode & libc::S_IFMT == libc::S_IFDIR);
        let opaque = upper_dir && self.is_opaque(&rel)?;
        let low = if upper_dir {
            self.merged_dir_lower(&rel, opaque)?.map(|(_, st)| st)
        } else {
            self.visible_lower(&parent_rel, name)?
        };
        let mut attr = up.or(low).ok_or_else(enoent)?;
        let kind = attr.st_mode & libc::S_IFMT;
        if upper_dir {
            if let Some(base) = low {
                attr.st_mode = base.st_mode;
            }
        }
        self.present(&mut attr, &rel)?;
        let id = self.inode_for(&rel, kind, up.is_some(), low.is_some(), opaque)?;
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
            let mut st = stat_at(&self.upper, b"")?;
            if let Some(lower) = self
                .lower_stat(b"")?
                .filter(|lower| lower.st_mode & libc::S_IFMT == libc::S_IFDIR)
            {
                st.st_mode = lower.st_mode;
            }
            return Ok(st);
        }
        if ino.in_upper {
            match stat_at(&self.upper, &ino.rel) {
                Ok(mut st) => {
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
                Err(e) if err_is(&e, libc::ENOENT) => {}
                Err(e) => return Err(e),
            }
        }
        if ino.in_lower {
            let lower_rel = self.lower_path(&ino.rel)?;
            if let Some(st) = self.lower_stat(&lower_rel)? {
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
        } else if let Some(h) = handle {
            match self.file_handle(inode, Some(h)) {
                Ok((file, _)) => stat_at(file, b"")?,
                Err(_) => self.current_stat(ino)?,
            }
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
        edit: impl FnOnce(&mut cow::CowMetaStore) -> io::Result<()>,
        directory: bool,
        create: impl FnOnce(&File) -> io::Result<()>,
    ) -> io::Result<()> {
        let (parent, name) = split_rel(rel)?;
        self.with_meta(edit, |upper| {
            create(upper)?;
            if let Err(e) = remove_whiteout(upper, parent, name) {
                let cleanup = if directory {
                    remove_tree(upper, rel)
                } else {
                    unlink_at(upper, rel, 0)
                };
                require_rollback(cleanup)?;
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
                let times = stat_times(&st);
                self.publish_entry(rel, |_| Ok(()), false, |upper| {
                    symlink_at(upper, rel, &target)?;
                    match set_times_at(upper, rel, &times) {
                        Ok(()) => Ok(()),
                        Err(e) if err_is(&e, libc::EOPNOTSUPP) => Ok(()),
                        Err(e) => {
                            require_rollback(unlink_at(upper, rel, 0))?;
                            Err(e)
                        }
                    }
                })?;
            }
            libc::S_IFDIR => {
                // A merged directory keeps its lower children. Recursively
                // publishing them would leave partial state on failure.
                let shown = st.st_mode & 0o7777;
                let host = host_mode(shown, true);
                let mode = self.copy_mode(rel, shown, host)?;
                let fields = Self::create_fields(mode, 0, 0);
                let times = stat_times(&st);
                let xattrs = match open_in_root(
                    &self.lower,
                    lower_rel,
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
                    None,
                ) {
                    Ok(d) => read_lower_xattrs(&d)?,
                    Err(e) if lower_absent_error(&e) => Vec::new(),
                    Err(e) => return Err(e),
                };
                self.publish_entry(
                    rel,
                    move |meta| {
                        Self::apply_fields(meta, rel, fields)?;
                        seed_lower_xattrs(meta, rel, xattrs)
                    },
                    true,
                    |upper| {
                        make_upper_dir(upper, rel, host)?;
                        if let Err(e) = set_times_at(upper, rel, &times) {
                            require_rollback(unlink_at(upper, rel, libc::AT_REMOVEDIR))?;
                            return Err(e);
                        }
                        Ok(())
                    },
                )?;
            }
            libc::S_IFREG => self.copy_up_file(
                rel,
                lower_rel,
                st.st_mode,
                truncate.then_some(0),
                MetaFields::default(),
                if truncate { None } else { Some(stat_times(&st)) },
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
        mut fields: MetaFields,
        times: Option<[libc::timespec; 2]>,
    ) -> io::Result<()> {
        let shown = lower_mode & 0o7777;
        let host = host_mode(shown, false);
        if fields.mode.is_none() {
            fields.mode = self.copy_mode(rel, shown, host)?;
        }
        let src = if size == Some(0) {
            None
        } else {
            Some(open_in_root(&self.lower, lower_rel, libc::O_RDONLY, None)?)
        };
        let lower_xattrs = match &src {
            Some(f) => read_lower_xattrs(f)?,
            None => Vec::new(),
        };
        self.publish_entry(
            rel,
            move |meta| {
                Self::apply_fields(meta, rel, fields)?;
                seed_lower_xattrs(meta, rel, lower_xattrs)
            },
            false,
            |upper| {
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
                rename_no_replace(upper, &tmp, rel)
            })();
            if result.is_err() {
                if let Err(e) = unlink_at(upper, &tmp, 0) {
                    warn!("overlay temporary file cleanup failed: {e}");
                }
            }
            result
        },
        )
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
        fields: MetaFields,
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
        let mut ino = self.inode(inode)?.clone();
        if ino.kind == libc::S_IFLNK
            && valid.intersects(
                SetattrValid::MODE | SetattrValid::SIZE | SetattrValid::CTIME,
            )
        {
            return Err(eopnotsupp());
        }
        let mut fields = MetaFields::default();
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
        if resize {
            match ino.kind {
                libc::S_IFREG => {}
                libc::S_IFDIR => return Err(eisdir()),
                _ => return Err(eopnotsupp()),
            }
        }
        let time_only = times.is_some() && !resize;
        if !ino.in_upper && (resize || time_only) {
            let lower_rel = self.lower_path(&ino.rel)?;
            match ino.kind {
                libc::S_IFDIR => {
                    self.ensure_upper_for_rel_at(&ino.rel, &lower_rel, false)?;
                    self.inode_mut(inode)?.in_upper = true;
                    ino.in_upper = true;
                }
                libc::S_IFREG => {
                    if let Some(lower) = self.copy_up_source(&ino.rel, &lower_rel)? {
                        if lower.st_mode & libc::S_IFMT != libc::S_IFREG {
                            return Err(io::Error::from_raw_os_error(libc::ESTALE));
                        }
                        self.copy_up_file(
                            &ino.rel,
                            &lower_rel,
                            lower.st_mode,
                            resize.then_some(attr.st_size as u64),
                            fields.clone(),
                            times,
                        )?;
                        self.inode_mut(inode)?.in_upper = true;
                        return self.getattr(inode, handle);
                    }
                    self.inode_mut(inode)?.in_upper = true;
                    ino.in_upper = true;
                }
                libc::S_IFLNK => {
                    self.ensure_upper_for_rel_at(&ino.rel, &lower_rel, false)?;
                    self.inode_mut(inode)?.in_upper = true;
                    ino.in_upper = true;
                }
                _ => {}
            }
        }
        let has_fields =
            fields.uid.is_some() || fields.gid.is_some() || fields.mode.is_some();
        let peers = if self.inode_hardlinked(inode, &ino.rel)? {
            self.hardlink_peers(&ino.rel)?
        } else {
            vec![ino.rel.clone()]
        };
        if resize {
            let fields_for_tx = fields.clone();
            let peers_for_tx = peers.clone();
            self.with_meta(
                move |meta| {
                    for peer in &peers_for_tx {
                        Self::apply_fields(meta, peer, fields_for_tx.clone())?;
                    }
                    Ok(())
                },
                |upper| {
                    let f =
                        open_in_root(upper, &ino.rel, libc::O_WRONLY | libc::O_NOFOLLOW, None)?;
                    if unsafe { libc::ftruncate(f.as_raw_fd(), attr.st_size) } < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                },
            )?;
        } else if has_fields {
            self.meta.update_meta_fields_paths(&peers, &fields)?;
        }
        if let Some(tv) = times.filter(|_| ino.in_upper || resize) {
            set_times_at(&self.upper, &ino.rel, &tv)?;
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
        let file = open_in_root(root, &path, host_open_flags(flags), None)?;
        let local = self.insert_file_handle(inode, file, ino.in_upper)?;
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
        let up = self.upper_stat(&rel)?;
        let lower_rel = self.lower_path(&rel)?;
        let low_raw = self.lower_stat(&lower_rel)?;
        let hidden = self.is_opaque(&parent_rel)? || self.has_whiteout(&parent_rel, name)?;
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
            let fields = Self::create_fields(
                (requested != host & 0o7777).then_some(requested),
                uid,
                gid,
            );
            let edit_rel = rel.as_slice();
            self.publish_entry(
                &rel,
                move |meta| Self::apply_fields(meta, edit_rel, fields),
                false,
                |upper| {
                    let f = open_in_root(
                        upper,
                        &rel,
                        host_open_flags(flags) | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW,
                        Some(host),
                    )?;
                    if unsafe { libc::fchmod(f.as_raw_fd(), host) } < 0 {
                        let e = io::Error::last_os_error();
                        require_rollback(unlink_at(upper, &rel, 0))?;
                        return Err(e);
                    }
                    Ok(())
                },
            )?;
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
        let fields = Self::create_fields(
            (requested != host & 0o7777).then_some(requested),
            uid,
            gid,
        );
        let edit_rel = rel.as_slice();
        self.publish_entry(
            &rel,
            move |meta| Self::apply_fields(meta, edit_rel, fields),
            true,
            |upper| {
                make_upper_dir(upper, &rel, host)?;
                if let Err(e) = mark_opaque(upper, &rel) {
                    require_rollback(remove_tree(upper, &rel))?;
                    return Err(e);
                }
                Ok(())
            },
        )?;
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
        let fields = Self::create_fields(None, uid, gid);
        let edit_rel = rel.as_slice();
        self.publish_entry(
            &rel,
            move |meta| Self::apply_fields(meta, edit_rel, fields),
            false,
            |upper| symlink_at(upper, &rel, target),
        )?;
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
        let fields = Self::create_fields(
            (requested != host & 0o7777).then_some(requested),
            uid,
            gid,
        );
        let edit_rel = rel.as_slice();
        self.publish_entry(
            &rel,
            move |meta| Self::apply_fields(meta, edit_rel, fields),
            false,
            |upper| {
                mknod_at(upper, &rel, host, rdev)?;
                if let Err(e) = chmod_at(upper, &rel, host) {
                    require_rollback(unlink_at(upper, &rel, 0))?;
                    return Err(e);
                }
                Ok(())
            },
        )?;
        self.lookup(parent, name)
    }

    fn saved_attributes(&self, rel: &[u8]) -> io::Result<MetaFields> {
        let mut saved = self.meta.get_meta(rel)?.unwrap_or_default();
        saved.redirect = None;
        Ok(saved)
    }

    fn inode_has_open_handle(&self, inode: u64) -> bool {
        self.handles.values().any(|h| match h {
            OHandle::File { inode: hi, .. } | OHandle::Dir { inode: hi, .. } => *hi == inode,
        })
    }

    fn detach_inode(&mut self, rel: &[u8], saved: Option<MetaFields>) {
        if let Some(id) = self.by_path.remove(rel) {
            if let Some(ino) = self.inodes.get_mut(&id) {
                ino.deleted = true;
                ino.in_upper = false;
                ino.in_lower = false;
                ino.saved =
                    saved.map(|saved| (saved, ino_for_path(rel) ^ 0x9e37_79b9_7f4a_7c15 ^ id));
            }
        }
    }

    fn unlink(&mut self, parent: u64, name: &[u8]) -> io::Result<()> {
        if is_internal_name(name) {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
        let parent_rel = self.live_inode(parent)?.rel.clone();
        let rel = join_rel(&parent_rel, name);
        let up = self.upper_stat(&rel)?;
        let low = self.visible_lower(&parent_rel, name)?;
        if let Some(st) = up.as_ref().or(low.as_ref()) {
            if st.st_mode & libc::S_IFMT == libc::S_IFDIR {
                return Err(eisdir());
            }
        }
        if up.is_none() && low.is_none() {
            return Err(enoent());
        }
        let id = self.by_path.get(&rel).copied();
        let saved = if id.map_or(false, |id| self.inode_has_open_handle(id)) {
            Some(self.saved_attributes(&rel)?)
        } else {
            None
        };
        if low.is_some() {
            ensure_upper_dir(self, &parent_rel)?;
        }
        let edit_rel = rel.clone();
        self.with_meta(
            move |meta| {
                let peers = meta.get_hardlink_aliases(&edit_rel)?;
                meta.remove_exact(&edit_rel)?;
                if let Some(mut peers) = peers {
                    peers.retain(|p| p.as_slice() != edit_rel.as_slice());
                    if !peers.is_empty() {
                        let encoded = encode_hardlink_paths(&peers)?;
                        meta.update_hardlink_aliases(&peers, &encoded)?;
                    }
                }
                Ok(())
            },
            |upper| {
                with_whiteout(upper, &parent_rel, name, low.is_some(), || {
                    if up.is_some() {
                        unlink_at(upper, &rel, 0)?;
                    }
                    Ok(())
                })
            },
        )?;
        if id.is_some() {
            self.detach_inode(&rel, saved);
        }
        Ok(())
    }

    fn merged_dir_has_visible_entries(&self, rel: &[u8]) -> io::Result<bool> {
        let mut whiteouts: HashSet<Vec<u8>> = HashSet::new();
        if let Some(entries) = open_dir_stream(&self.upper, rel)? {
            for (name, _) in entries {
                if let Some(target) = name.strip_prefix(WH_PREFIX) {
                    whiteouts.insert(target.to_vec());
                } else if !is_internal_name(&name) {
                    return Ok(true);
                }
            }
        }
        if let Some((lower_rel, _)) = self.merged_dir_lower(rel, self.is_opaque(rel)?)? {
            if let Some(entries) = open_dir_stream(&self.lower, &lower_rel)? {
                for (name, _) in entries {
                    if is_internal_name(&name) || whiteouts.contains(&name) {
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
        let up = self.upper_stat(&rel)?;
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
        let id = self.by_path.get(&rel).copied();
        let saved = if id.map_or(false, |id| self.inode_has_open_handle(id)) {
            Some(self.saved_attributes(&rel)?)
        } else {
            None
        };
        if low.is_some() {
            ensure_upper_dir(self, &parent_rel)?;
        }
        self.with_meta(
            |meta| meta.remove_tree(&rel),
            |upper| {
                with_whiteout(upper, &parent_rel, name, low.is_some(), || {
                    if up.is_some() {
                        // A recursive failure may already have deleted whiteouts.
                        require_rollback(remove_tree(upper, &rel))?;
                    }
                    Ok(())
                })
            },
        )?;
        if id.is_some() {
            self.detach_inode(&rel, saved);
        }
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
        let old_up = self.upper_stat(&old_rel)?;
        let old_low = self.visible_lower(&old_parent, oldname)?;
        let source = old_up.or(old_low).ok_or_else(enoent)?;
        let old_is_dir = source.st_mode & libc::S_IFMT == libc::S_IFDIR;
        let new_up = self.upper_stat(&new_rel)?;
        let new_low = self.visible_lower(&new_parent, newname)?;
        if let Some(dst) = new_up.or(new_low) {
            if flags & libc::RENAME_NOREPLACE != 0 {
                return Err(io::Error::from_raw_os_error(libc::EEXIST));
            }
            if old_rel == new_rel {
                return Ok(());
            }
            let same_upper = old_up
                .as_ref()
                .zip(new_up.as_ref())
                .is_some_and(|(a, b)| a.st_dev == b.st_dev && a.st_ino == b.st_ino);
            let same_lower = old_up.is_none()
                && new_up.is_none()
                && old_low
                    .as_ref()
                    .zip(new_low.as_ref())
                    .is_some_and(|(a, b)| a.st_dev == b.st_dev && a.st_ino == b.st_ino);
            if same_upper || same_lower {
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
        let replaced_id = self.by_path.get(&new_rel).copied();
        let replaced_saved = if replaced_id
            .map_or(false, |id| self.inode_has_open_handle(id))
        {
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
        let opaque = old_is_dir && self.is_opaque(&old_rel)?;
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
            .has_whiteout(&new_parent, newname)?
            .then(|| join_rel(&new_parent, &[WH_PREFIX, newname].concat()));
        let covered =
            if redirect.is_empty() && dst_whiteout.is_some() && !self.is_opaque(&new_parent)? {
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
        let meta_old = old_rel.clone();
        let meta_new = new_rel.clone();
        let meta_redirect = redirect.clone();
        let source_times = stat_times(&source);
        let lower_dir_xattrs = if lower_only {
            let lower_rel = self.lower_path(&old_rel)?;
            match open_in_root(
                &self.lower,
                &lower_rel,
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
                None,
            ) {
                Ok(d) => read_lower_xattrs(&d)?,
                Err(e) if lower_absent_error(&e) => Vec::new(),
                Err(e) => return Err(e),
            }
        } else {
            Vec::new()
        };
        self.with_meta(
            move |meta| {
                let old_groups = meta.hardlink_groups_under(&meta_old)?;
                let dst_peers = meta.get_hardlink_aliases(&meta_new)?;
                meta.remove_tree(&meta_new)?;
                meta.rename_prefix(&meta_old, &meta_new)?;
                if let Some(mut peers) = dst_peers {
                    peers.retain(|p| p.as_slice() != meta_new.as_slice());
                    if !peers.is_empty() {
                        let encoded = encode_hardlink_paths(&peers)?;
                        meta.update_hardlink_aliases(&peers, &encoded)?;
                    }
                }
                let old_child = {
                    let mut p = meta_old.clone();
                    p.push(b'/');
                    p
                };
                for group in old_groups {
                    let mut mapped: Vec<Vec<u8>> = group
                        .into_iter()
                        .map(|p| {
                            if p.as_slice() == meta_old.as_slice() {
                                meta_new.clone()
                            } else if p.starts_with(&old_child) {
                                let mut out = meta_new.clone();
                                out.extend_from_slice(&p[meta_old.len()..]);
                                out
                            } else {
                                p
                            }
                        })
                        .collect();
                    mapped.sort();
                    mapped.dedup();
                    if !mapped.is_empty() {
                        let encoded = encode_hardlink_paths(&mapped)?;
                        meta.update_hardlink_aliases(&mapped, &encoded)?;
                    }
                }
                if !meta_redirect.is_empty() {
                    meta.update_meta_fields(&meta_new, move |f| {
                        f.redirect = Some(meta_redirect);
                        if mode != u32::MAX && f.mode.is_none() {
                            f.mode = Some(mode);
                        }
                    })?;
                }
                seed_lower_xattrs(meta, &meta_new, lower_dir_xattrs)
            },
            |upper| {
            with_whiteout(upper, &old_parent, oldname, old_low.is_some(), || {
                // Stage marker-only destinations and the destination whiteout.
                // No fallible marker operation may follow publication.
                let dst_dir = (old_is_dir && new_up.is_some()).then_some(new_rel.as_slice());
                with_staged_entry(upper, dst_whiteout.as_deref(), false, || {
                    with_staged_entry(upper, dst_dir, true, || {
                        if lower_only {
                            // Already protected by the filter lock. The new
                            // directory is the entire redirect, with no copy.
                            make_upper_dir(upper, &new_rel, dir_host)?;
                            if let Err(e) = set_times_at(upper, &new_rel, &source_times) {
                                require_rollback(unlink_at(
                                    upper,
                                    &new_rel,
                                    libc::AT_REMOVEDIR,
                                ))?;
                                return Err(e);
                            }
                            return Ok(());
                        }
                        if need_opaque {
                            mark_opaque(upper, &old_rel)?;
                        }
                        let result = if flags == libc::RENAME_NOREPLACE {
                            rename_no_replace(upper, &old_rel, &new_rel)
                        } else {
                            rename_at(upper, &old_rel, &new_rel, flags)
                        };
                        if result.is_err() && need_opaque {
                            let opaque = join_rel(&old_rel, OPAQUE_NAME);
                            require_rollback(unlink_at(upper, &opaque, 0))?;
                        }
                        result
                    })
                })
            })
        },
        )?;
        if replaced_id.is_some() {
            self.detach_inode(&new_rel, replaced_saved);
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
        let src_rel = ino.rel.clone();
        let mut peers = self
            .meta
            .get_hardlink_aliases(&src_rel)?
            .unwrap_or_else(|| vec![src_rel.clone()]);
        if !peers.iter().any(|p| p.as_slice() == src_rel.as_slice()) {
            peers.push(src_rel.clone());
        }
        if !peers.iter().any(|p| p.as_slice() == new_rel.as_slice()) {
            peers.push(new_rel.clone());
        }
        peers.sort();
        peers.dedup();
        let encoded = encode_hardlink_paths(&peers)?;
        let edit_src = src_rel.clone();
        let edit_dst = new_rel.clone();
        self.publish_entry(
            &new_rel,
            move |meta| {
                meta.copy_override_entry(&edit_src, &edit_dst)?;
                meta.update_hardlink_aliases(&peers, &encoded)?;
                Ok(())
            },
            false,
            |upper| link_at(upper, &ino.rel, upper, &new_rel),
        )?;
        if let Some(src) = self.inodes.get_mut(&inode) {
            src.hardlinked = Some(true);
        }
        self.lookup(newparent, newname)
    }

    fn readlink(&mut self, inode: u64) -> io::Result<Vec<u8>> {
        let ino = self.live_inode(inode)?.clone();
        if ino.in_upper {
            match readlink_at(&self.upper, &ino.rel) {
                Ok(v) => return Ok(v),
                Err(e) if err_is(&e, libc::ENOENT) => {}
                Err(e) => return Err(e),
            }
        }
        if !ino.in_lower {
            return Err(enoent());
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
        let mut whiteouts: HashSet<Vec<u8>> = HashSet::new();
        if let Some(list) = open_dir_stream(&self.upper, &ino.rel)? {
            for (name, dt) in list {
                if let Some(target) = name.strip_prefix(WH_PREFIX) {
                    whiteouts.insert(target.to_vec());
                    continue;
                }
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
                    if is_internal_name(&name)
                        || seen.contains_key(&name)
                        || whiteouts.contains(&name)
                    {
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
        self.insert_dir_handle(inode, entries)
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
            match stat_path(&vol.join(name)) {
                Ok(st) => entries.push(OwnedDirEntry {
                    name: CString::new(name).unwrap(),
                    ino: st.st_ino,
                    type_: libc::DT_DIR as u32,
                }),
                Err(e) if err_is(&e, libc::ENOENT) || err_is(&e, libc::ENOTDIR) => {}
                Err(e) => return Err(e),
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
    let (backup, ()) = reserve_temp(path, |tmp| rename_no_replace(upper, path, tmp))?;
    if let Err(e) = op() {
        require_rollback(rename_no_replace(upper, &backup, path))?;
        return Err(e);
    }
    // The new name is already visible. A cleanup failure leaves only a
    // reserved entry and must not roll back the staged metadata transaction.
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
                require_rollback(remove_whiteout(upper, parent_rel, name))?;
            }
            result
        }
        Err(e) if err_is(&e, libc::EEXIST) => op(),
        Err(e) => Err(e),
    }
}

fn make_upper_dir(upper: &File, rel: &[u8], host: u32) -> io::Result<()> {
    mkdir_at(upper, rel, 0o770)?;
    #[cfg(test)]
    tests::fail_dir_op_if_requested()?;
    if let Err(e) = chmod_at(upper, rel, host) {
        require_rollback(unlink_at(upper, rel, libc::AT_REMOVEDIR))?;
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
        let shown = match ov.lower_stat(&lower_cur)? {
            Some(st) if st.st_mode & libc::S_IFMT == libc::S_IFDIR => {
                st.st_mode as u32 & 0o7777
            }
            Some(_) => return Err(enotdir()),
            None => 0o770,
        };
        let host = host_mode(shown, true);
        // Scaffolding for whiteouts must remain possible at both limits.
        // A non-opaque merged directory inherits the immutable lower mode.
        ov.check_meta()?;
        if let Err(e) = make_upper_dir(&ov.upper, &cur, host) {
            if uncertain_publication(&e) {
                ov.meta.publication_failed(&e)?;
            }
            return Err(e);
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

// A failed undo must reach with_meta even through nested staging helpers.
fn require_rollback(result: io::Result<()>) -> io::Result<()> {
    result.map_err(|e| {
        error!("overlay namespace rollback failed: {e}");
        io::Error::from_raw_os_error(libc::EIO)
    })
}

// A remote server can apply a change before the client loses the reply.
// Treat interrupted waits and transport errors like an ambiguous I/O failure.
fn uncertain_publication(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        None | Some(
            libc::EIO | libc::EREMOTEIO | libc::ESTALE | libc::ETIMEDOUT | libc::EINTR
                | libc::ENOTCONN | libc::ECONNRESET | libc::ECONNABORTED | libc::ECONNREFUSED
                | libc::EPIPE | libc::ENETDOWN | libc::ENETRESET | libc::ENETUNREACH
                | libc::EHOSTDOWN | libc::EHOSTUNREACH
        )
    )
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
    #[cfg(test)]
    tests::fail_dir_op_if_requested()?;
    unlink_at(root, rel, libc::AT_REMOVEDIR)
}

const META_FLAG_UID: u8 = 1 << 0;
const META_FLAG_GID: u8 = 1 << 1;
const META_FLAG_MODE: u8 = 1 << 2;
const META_FLAG_REDIRECT: u8 = 1 << 3;
const META_FLAG_META_MASK: u8 = META_FLAG_UID
    | META_FLAG_GID
    | META_FLAG_MODE
    | META_FLAG_REDIRECT;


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

#[cfg(test)]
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

#[cfg(test)]
fn override_xattr_bytes(ov: &Override) -> usize {
    xattr_parts_bytes(&ov.xattrs, &ov.xattr_removed)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum XattrState {
    Absent,
    Masked,
    Present(usize),
}

#[derive(Clone)]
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

#[cfg(test)]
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

/// Guest virtual metadata. Timestamps are deliberately not stored: the guest
/// sees host file times, so metadata-only uid/gid/mode/xattr changes do not
/// advance ctime.
#[derive(Clone, Debug, Default)]
struct MetaFields {
    uid: Option<u32>,
    gid: Option<u32>,
    mode: Option<u32>,
    redirect: Option<Vec<u8>>,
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

fn read_lower_xattrs(file: &File) -> io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let fd = file.as_raw_fd();
    let mut out = Vec::new();
    for name in fd_list_xattrs(fd)? {
        if is_internal_xattr_name(&name) || !valid_meta_xattr_name(&name) {
            continue;
        }
        let Some(len) = xattr_len(fd, &name) else {
            continue;
        };
        if len > MAX_XATTR_VALUE {
            continue;
        }
        match fd_get_xattr(fd, &name, len as u32) {
            Ok(GetxattrReply::Value(value)) => out.push((name, value)),
            Ok(GetxattrReply::Count(_)) => {}
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::ENODATA)
                        | Some(libc::EPERM)
                        | Some(libc::EACCES)
                        | Some(libc::EOPNOTSUPP)
                        | Some(libc::ERANGE)
                ) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

fn seed_lower_xattrs(
    meta: &mut cow::CowMetaStore,
    rel: &[u8],
    xattrs: Vec<(Vec<u8>, Vec<u8>)>,
) -> io::Result<()> {
    for (name, value) in xattrs {
        if matches!(meta.xattr_state(rel, &name)?, XattrState::Absent) {
            meta.update_xattr(rel, XattrOp::Set(name, value))?;
        }
    }
    Ok(())
}

impl SandswapFs {
    fn sync_overlay_meta_to(&self, identity: u64, target: u64) -> io::Result<()> {
        loop {
            let step = {
                let mut st = self
                    .state
                    .lock()
                    .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
                let ov = st
                    .overlay
                    .as_mut()
                    .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))?;
                if ov.root_id != identity {
                    return Err(io::Error::from_raw_os_error(libc::ESTALE));
                }
                ov.meta.prepare_sync(target)?
            };
            match step {
                cow::CowSyncStep::Wait { completion, seq } => completion.wait_seq(seq),
                cow::CowSyncStep::Done => return Ok(()),
            }
        }
    }
}

impl FileSystem for SandswapFs {
    type Inode = u64;
    type Handle = u64;
    type DirIter = SandswapDirIter;

    fn init(&self, capable: FsOptions) -> io::Result<FsOptions> {
        self.inner.init(capable)
    }

    fn destroy(&self) {
        let ov = if let Ok(mut st) = self.state.lock() {
            st.volume_root = None;
            st.overlay.take()
        } else {
            None
        };
        self.volume_root_ino.store(0, Ordering::Release);
        self.overlay_active.store(false, Ordering::Release);
        if let Some(mut ov) = ov {
            if let Err(e) = ov.finish_meta() {
                error!("overlay metadata sync on destroy failed: {e}");
            }
        }
        self.inner.destroy();
    }

    fn get_root_ino(&self) -> io::Result<u64> {
        self.inner.get_root_ino()
    }

    fn revoke_agent_state(&self) -> io::Result<()> {
        let ov = {
            let mut st = self
                .state
                .lock()
                .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
            st.volume_root = None;
            st.overlay.take()
        };
        let inner = self.inner.revoke_agent_state();
        self.volume_root_ino.store(0, Ordering::Release);
        self.overlay_active.store(false, Ordering::Release);
        // Detach even on error. A failed sync must never leave the outgoing
        // handles reachable, or allow the caller to acknowledge this switch.
        if let Some(mut ov) = ov {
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
        // reading the COW metadata snapshot must not block root lookups or
        // the outgoing tenant's teardown. The returned handle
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
        if parent == ROOT_ID && f_info.is_some() {
            let mut st = self
                .state
                .lock()
                .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
            let entry = self.inner.lookup(ctx, parent, name, f_info)?;
            st.volume_root = Some(entry.inode);
            self.volume_root_ino.store(entry.inode, Ordering::Release);
            return Ok(entry);
        }
        let vr = self.volume_root_ino.load(Ordering::Acquire);
        if vr != 0 && parent == vr {
            let mut st = self
                .state
                .lock()
                .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
            if let Some(ov) = st.overlay.as_mut() {
                let n = name.as_c_str().to_bytes();
                if n == b"rootfs" {
                    return ov.root_entry();
                }
                if is_hidden_volume_entry(n) {
                    return Err(enoent());
                }
            }
        }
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
        if self.volume_root_inode(inode) {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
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
            let (file, identity, target) = {
                let mut st = self
                    .state
                    .lock()
                    .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
                let ov = st
                    .overlay
                    .as_mut()
                    .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))?;
                let h = Self::inner_handle(handle);
                let file = {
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
                ov.check_meta()?;
                (file, ov.root_id, ov.meta.sync_target())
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
            self.sync_overlay_meta_to(identity, target)?;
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
            let h = Self::inner_handle(handle);
            if let Ok(mut st) = self.state.lock() {
                if let Some(ov) = st.overlay.as_mut() {
                    ov.remove_handle(h, inode)?;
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
        if self.volume_root_inode(inode) {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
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
        if self.volume_root_inode(inode) {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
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
        let vr = self.volume_root_ino.load(Ordering::Acquire);
        if vr != 0 && inode == vr {
            let mut st = self
                .state
                .lock()
                .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
            let ov = st
                .overlay
                .as_mut()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))?;
            let entries = ov.dir_entries_for_volume()?;
            let local = ov.insert_dir_handle(inode, entries)?;
            return Ok((Some(OVL_BIT | local), OpenOptions::empty()));
        }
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
            let (dir, identity, target) = {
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
                    Some(OHandle::Dir {
                        inode: dir_inode, ..
                    }) => {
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
                let (dir, target) = if Self::is_overlay_ino(id) {
                    ov.prepare_fsyncdir(id)?
                } else {
                    (None, ov.meta.sync_target())
                };
                (dir, ov.root_id, target)
            };
            if let Some(dir) = dir {
                dir.sync_all()?;
            }
            return self.sync_overlay_meta_to(identity, target);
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
            let h = Self::inner_handle(handle);
            if let Ok(mut st) = self.state.lock() {
                if let Some(ov) = st.overlay.as_mut() {
                    ov.remove_handle(h, inode)?;
                }
            }
            return Ok(());
        }
        self.inner.releasedir(ctx, inode, flags, handle)
    }
}


impl crate::filesystem::SerializableFileSystem for SandswapFs {
    fn prepare_serialization(&self, cancel: Arc<AtomicBool>) -> io::Result<()> {
        if self.overlay_active.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "overlay-rw state serialization is not supported",
            ));
        }
        crate::filesystem::SerializableFileSystem::prepare_serialization(&self.inner, cancel)
    }

    fn serialize(&self, state_pipe: File) -> io::Result<()> {
        if self.overlay_active.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "overlay-rw state serialization is not supported",
            ));
        }
        crate::filesystem::SerializableFileSystem::serialize(&self.inner, state_pipe)
    }

    fn deserialize_and_apply(&self, state_pipe: File) -> io::Result<()> {
        if self.overlay_active.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "overlay-rw state deserialization is not supported",
            ));
        }
        crate::filesystem::SerializableFileSystem::deserialize_and_apply(&self.inner, state_pipe)
    }

    fn serialize_data(&self) -> io::Result<Vec<u8>> {
        if self.overlay_active.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "overlay-rw state serialization is not supported",
            ));
        }
        crate::filesystem::SerializableFileSystem::serialize_data(&self.inner)
    }

    fn deserialize_and_apply_data(&self, serialized: &Vec<u8>) -> io::Result<()> {
        if self.overlay_active.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "overlay-rw state deserialization is not supported",
            ));
        }
        crate::filesystem::SerializableFileSystem::deserialize_and_apply_data(&self.inner, serialized)
    }
}

#[cfg(test)]
#[path = "sandswapfs_tests.rs"]
mod tests;
