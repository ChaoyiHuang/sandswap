// Copyright 2026 Sandswap. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! Virtual POSIX metadata store (`VStat`) for the native Rust CoW OverlayFS backend.
//!
//! Host files under `sandvmm` (uid 987, 0 capabilities) are always owned by
//! `sandvmm:sandswap` with uniform accessible permissions (`0660`/`2770`) so:
//!   1. `sandvmm` never requires `CAP_CHOWN`/`CAP_FOWNER`/`CAP_DAC_OVERRIDE` or
//!      `seteffuid` (eliminating `EPERM` when `apt`/`dpkg` drops to `_apt` or runs
//!      `chown`/`chmod`).
//!   2. `sandprov` can always clean up volumes without `EACCES` orphans.
//!   3. Override updates use a checksummed per-volume log and compact snapshot.

use std::collections::HashMap;
use std::convert::TryInto;
use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::sync::{Mutex, RwLock};

const MAX_ENTRIES: usize = 262144;
const MAX_METADATA_BYTES: u64 = 32 * 1024 * 1024;
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid overlay metadata")
}
pub const SNAP_MAGIC: &[u8; 5] = b"VSTS\x01";

const SNAP_FILENAME: &str = "vstat.snap";
const SNAP_TMP_FILENAME: &str = "vstat.snap.tmp";
const WAL_FILENAME: &str = "vstat.wal";

/// Compact WAL automatically once it exceeds 4 MiB.
const WAL_COMPACT_THRESHOLD_BYTES: u64 = 4 * 1024 * 1024;

// Entry serialization flag bits (snapshot and WAL SET records).
const FLAG_UID: u8 = 1 << 0;
const FLAG_GID: u8 = 1 << 1;
const FLAG_MODE: u8 = 1 << 2;
const FLAG_RDEV: u8 = 1 << 3;
const FLAG_REDIRECT: u8 = 1 << 4;
const FLAG_OPAQUE: u8 = 1 << 5;
const FLAG_LINK: u8 = 1 << 6;

// WAL operation codes.
const WAL_OP_SET: u8 = 1;
const WAL_OP_DELETE: u8 = 2;
const WAL_OP_RENAME: u8 = 3;
const WAL_OP_CLEAR_PREFIX: u8 = 4;
const WAL_OP_LINK: u8 = 5;

/// Guest-visible virtual metadata for a single overlay path.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VStatEntry {
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    /// Guest permission + special bits (e.g. `0o755`, `0o4755`, `0o1777`).
    /// File type bits (`S_IFMT`) are preserved from the backing inode.
    pub mode: Option<u32>,
    pub rdev: Option<u32>,
    /// Origin redirect: relative path in lower layers for a renamed merged directory.
    pub redirect: Option<String>,
    /// Marks a directory as opaque (shadows lower layers unless `redirect` is set).
    pub opaque: bool,
    // WAL sequence of the first link. Host inode numbers are node-local.
    pub(super) link_group: Option<u64>,
}

impl VStatEntry {
    pub fn is_empty(&self) -> bool {
        self.uid.is_none()
            && self.gid.is_none()
            && self.mode.is_none()
            && self.rdev.is_none()
            && self.redirect.is_none()
            && self.link_group.is_none()
            && !self.opaque
    }
}

struct WalWriter {
    file: File,
    size_bytes: u64,
    sequence: u64,
    failed: bool,
}

/// Thread-safe virtual metadata store for one mounted `overlay-rw` volume.
pub struct VStatStore {
    meta_dir: File,
    // Serialize mutation through snapshot publication and WAL truncation.
    writer: Mutex<()>,
    /// Mutable per-instance overrides keyed by normalized relative path
    /// (e.g. `""` for root, `"etc/passwd"`, `"var/lib/dpkg"`).
    upper_meta: RwLock<HashMap<String, VStatEntry>>,
    /// Serialized append-only WAL writer.
    wal: Mutex<WalWriter>,
}

/// Compute standard IEEE 802.3 CRC32 without external crate dependencies.
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Normalize a relative overlay path (strips leading/trailing slashes).
pub fn normalize_rel_path(path: &str) -> &str {
    path.trim_matches('/')
}

fn open_file_at(
    dir_fd: RawFd,
    name: &str,
    flags: libc::c_int,
    mode: libc::mode_t,
) -> io::Result<File> {
    let c_name = CString::new(name).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: `dir_fd` is a valid directory fd and `c_name` is a NUL-terminated C string.
    let fd = unsafe {
        libc::openat(
            dir_fd,
            c_name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            mode,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was freshly returned by `openat` and ownership is transferred to `File`.
    let f = unsafe { File::from_raw_fd(fd) };
    if !f.metadata()?.is_file() {
        return Err(invalid());
    }
    Ok(f)
}

fn fchmod_fd(fd: RawFd, mode: libc::mode_t) {
    // Best-effort: preserve 0660 group-writability regardless of process umask.
    // SAFETY: `fd` is a valid open file descriptor.
    let _ = unsafe { libc::fchmod(fd, mode) };
}

fn rename_at(dir_fd: RawFd, old_name: &str, new_name: &str) -> io::Result<()> {
    let c_old = CString::new(old_name).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    let c_new = CString::new(new_name).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: `dir_fd` is valid and both names are NUL-terminated C strings.
    let rc = unsafe { libc::renameat(dir_fd, c_old.as_ptr(), dir_fd, c_new.as_ptr()) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn unlink_at(dir_fd: RawFd, name: &str) {
    if let Ok(c_name) = CString::new(name) {
        // SAFETY: `dir_fd` is valid and `c_name` is NUL-terminated.
        let _ = unsafe { libc::unlinkat(dir_fd, c_name.as_ptr(), 0) };
    }
}

fn read_bounded(f: File) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    f.take(MAX_METADATA_BYTES + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_METADATA_BYTES {
        return Err(invalid());
    }
    Ok(data)
}

fn check_path(s: &str) -> io::Result<()> {
    if s.len() > 4096
        || s.contains('\0')
        || !s.is_empty()
            && s.split('/').any(|p| {
                matches!(p, "" | "." | "..") || p.len() > 255 || super::is_hidden_name(p.as_bytes())
            })
    {
        return Err(invalid());
    }
    Ok(())
}
fn read_u8(buf: &[u8], off: &mut usize) -> io::Result<u8> {
    let b = *buf
        .get(*off)
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "truncated u8"))?;
    *off += 1;
    Ok(b)
}

fn read_u32_le(buf: &[u8], off: &mut usize) -> io::Result<u32> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "offset overflow"))?;
    if end > buf.len() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated u32",
        ));
    }
    let val = u32::from_le_bytes([buf[*off], buf[*off + 1], buf[*off + 2], buf[*off + 3]]);
    *off = end;
    Ok(val)
}

fn read_string(buf: &[u8], off: &mut usize) -> io::Result<String> {
    let len = read_u32_le(buf, off)? as usize;
    let end = off
        .checked_add(len)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "string length overflow"))?;
    if end > buf.len() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated string",
        ));
    }
    let s = std::str::from_utf8(&buf[*off..end])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 string"))?
        .to_string();
    *off = end;
    check_path(&s)?;
    Ok(s)
}

fn encode_string(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u32).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn encode_entry(out: &mut Vec<u8>, path: &str, entry: &VStatEntry) {
    encode_string(out, path);
    let mut flags = 0u8;
    if entry.uid.is_some() {
        flags |= FLAG_UID;
    }
    if entry.gid.is_some() {
        flags |= FLAG_GID;
    }
    if entry.mode.is_some() {
        flags |= FLAG_MODE;
    }
    if entry.rdev.is_some() {
        flags |= FLAG_RDEV;
    }
    if entry.redirect.is_some() {
        flags |= FLAG_REDIRECT;
    }
    if entry.opaque {
        flags |= FLAG_OPAQUE;
    }
    if entry.link_group.is_some() {
        flags |= FLAG_LINK;
    }
    out.push(flags);
    if let Some(uid) = entry.uid {
        out.extend_from_slice(&uid.to_le_bytes());
    }
    if let Some(gid) = entry.gid {
        out.extend_from_slice(&gid.to_le_bytes());
    }
    if let Some(mode) = entry.mode {
        out.extend_from_slice(&(mode & 0o7777).to_le_bytes());
    }
    if let Some(rdev) = entry.rdev {
        out.extend_from_slice(&rdev.to_le_bytes());
    }
    if let Some(ref redirect) = entry.redirect {
        encode_string(out, redirect);
    }
    if let Some(id) = entry.link_group {
        out.extend_from_slice(&id.to_le_bytes());
    }
}

fn decode_entry(buf: &[u8], off: &mut usize) -> io::Result<(String, VStatEntry)> {
    let path = read_string(buf, off)?;
    let flags = read_u8(buf, off)?;
    let uid = if flags & FLAG_UID != 0 {
        Some(read_u32_le(buf, off)?)
    } else {
        None
    };
    let gid = if flags & FLAG_GID != 0 {
        Some(read_u32_le(buf, off)?)
    } else {
        None
    };
    let mode = if flags & FLAG_MODE != 0 {
        Some(read_u32_le(buf, off)? & 0o7777)
    } else {
        None
    };
    let rdev = if flags & FLAG_RDEV != 0 {
        Some(read_u32_le(buf, off)?)
    } else {
        None
    };
    let redirect = if flags & FLAG_REDIRECT != 0 {
        Some(read_string(buf, off)?)
    } else {
        None
    };
    if flags & 0x80 != 0 {
        return Err(invalid());
    }
    let link_group = if flags & FLAG_LINK != 0 {
        let lo = read_u32_le(buf, off)? as u64;
        let hi = read_u32_le(buf, off)? as u64;
        Some((hi << 32) | lo)
    } else {
        None
    };
    let opaque = flags & FLAG_OPAQUE != 0;
    Ok((
        path,
        VStatEntry {
            uid,
            gid,
            mode,
            rdev,
            redirect,
            opaque,
            link_group,
        },
    ))
}

fn apply_rename_prefix(map: &mut HashMap<String, VStatEntry>, old_prefix: &str, new_prefix: &str) {
    let old_p = normalize_rel_path(old_prefix);
    let new_p = normalize_rel_path(new_prefix);
    if old_p == new_p {
        return;
    }

    let mut moved: Vec<(String, VStatEntry)> = Vec::new();
    let old_slash = if old_p.is_empty() {
        String::new()
    } else {
        format!("{}/", old_p)
    };

    let keys: Vec<String> = map
        .keys()
        .filter(|k| {
            k.as_str() == old_p || (!old_slash.is_empty() && k.starts_with(old_slash.as_str()))
        })
        .cloned()
        .collect();

    for key in keys {
        if let Some(val) = map.remove(&key) {
            let new_key = if key == old_p {
                new_p.to_string()
            } else {
                let suffix = &key[old_slash.len()..];
                if new_p.is_empty() {
                    suffix.to_string()
                } else {
                    format!("{}/{}", new_p, suffix)
                }
            };
            moved.push((new_key, val));
        }
    }

    // Remove anything overwritten at the destination prefix first.
    apply_clear_prefix(map, new_p);

    for (k, v) in moved {
        map.insert(k, v);
    }
}

fn apply_clear_prefix(map: &mut HashMap<String, VStatEntry>, prefix: &str) {
    let p = normalize_rel_path(prefix);
    if p.is_empty() {
        map.clear();
        return;
    }
    let p_slash = format!("{}/", p);
    map.retain(|k, _| k != p && !k.starts_with(p_slash.as_str()));
}

impl VStatStore {
    /// Open or initialize the VStat store for one volume.
    pub fn open(meta_dir: File) -> io::Result<Self> {
        let mut sequence = 0;

        let mut upper_map = HashMap::new();

        // 1. Load compacted snapshot if present.
        match open_file_at(
            meta_dir.as_raw_fd(),
            SNAP_FILENAME,
            libc::O_RDONLY | libc::O_NOFOLLOW,
            0,
        ) {
            Ok(f) => {
                sequence = Self::load_snapshot_bytes(&read_bounded(f)?, &mut upper_map)?;
            }
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
            Err(e) => return Err(e),
        }

        // Replay and tail repair must use the same inode.
        let wal_file = open_file_at(
            meta_dir.as_raw_fd(),
            WAL_FILENAME,
            libc::O_RDWR | libc::O_CREAT | libc::O_APPEND,
            0o660,
        )?;
        fchmod_fd(wal_file.as_raw_fd(), 0o660);
        let data = read_bounded(wal_file.try_clone()?)?;
        let wal_size = Self::replay_wal_bytes(&data, &mut upper_map, &mut sequence)?;
        if wal_size < data.len() as u64 {
            wal_file.set_len(wal_size)?;
        }

        Ok(VStatStore {
            meta_dir,
            writer: Mutex::new(()),
            upper_meta: RwLock::new(upper_map),
            wal: Mutex::new(WalWriter {
                file: wal_file,
                size_bytes: wal_size,
                sequence,
                failed: false,
            }),
        })
    }

    fn load_snapshot_bytes(data: &[u8], out: &mut HashMap<String, VStatEntry>) -> io::Result<u64> {
        if data.len() < SNAP_MAGIC.len() + 8 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "vstat.snap too short",
            ));
        }
        if &data[..SNAP_MAGIC.len()] != SNAP_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid vstat.snap magic",
            ));
        }
        let body = &data[..data.len() - 4];
        let mut crc_off = data.len() - 4;
        let expected_crc = read_u32_le(data, &mut crc_off)?;
        let actual_crc = crc32_ieee(body);
        if actual_crc != expected_crc {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "vstat.snap CRC32 mismatch",
            ));
        }
        let mut off = SNAP_MAGIC.len();
        let sequence = u64::from_le_bytes(
            body.get(off..off + 8)
                .ok_or_else(invalid)?
                .try_into()
                .unwrap(),
        );
        off += 8;
        let count = read_u32_le(body, &mut off)?;
        if count as usize > MAX_ENTRIES {
            return Err(invalid());
        }
        for _ in 0..count {
            let (path, entry) = decode_entry(body, &mut off)?;
            out.insert(path, entry);
        }
        if off != body.len() {
            return Err(invalid());
        }
        Ok(sequence)
    }

    // Ignore only a torn final append. A full frame with a bad checksum
    // must not silently roll back acknowledged ownership changes.
    fn replay_wal_bytes(
        data: &[u8],
        map: &mut HashMap<String, VStatEntry>,
        sequence: &mut u64,
    ) -> io::Result<u64> {
        let mut linked = HashMap::new();
        let mut valid = 0;
        while data.len() - valid >= 8 {
            let mut off = valid;
            let len = read_u32_le(data, &mut off)? as usize;
            let crc = read_u32_le(data, &mut off)?;
            if !(9..=16384).contains(&len) {
                return Err(invalid());
            }
            let Some(frame) = data.get(off..off + len) else {
                break;
            };
            if crc32_ieee(frame) != crc {
                return Err(invalid());
            }
            valid = off + len;
            let seq = u64::from_le_bytes(frame[..8].try_into().unwrap());
            // Snapshot rename can be durable before WAL truncation.
            if seq <= *sequence {
                continue;
            }
            if Some(seq) != sequence.checked_add(1) {
                return Err(invalid());
            }
            *sequence = seq;
            let mut p = 9;
            match frame[8] {
                WAL_OP_SET | WAL_OP_LINK => {
                    let (key, val) = decode_entry(frame, &mut p)?;
                    if let Some(group) = val.link_group {
                        if group == 0 || group > seq {
                            return Err(invalid());
                        }
                        linked.insert(group, val.clone());
                    }
                    if frame[8] == WAL_OP_LINK {
                        if val.link_group.is_none() {
                            return Err(invalid());
                        }
                        map.insert(read_string(frame, &mut p)?, val.clone());
                    }
                    map.insert(key, val);
                }
                WAL_OP_DELETE => {
                    map.remove(&read_string(frame, &mut p)?);
                }
                WAL_OP_RENAME => apply_rename_prefix(
                    map,
                    &read_string(frame, &mut p)?,
                    &read_string(frame, &mut p)?,
                ),
                WAL_OP_CLEAR_PREFIX => apply_clear_prefix(map, &read_string(frame, &mut p)?),
                _ => return Err(invalid()),
            }
            if p != frame.len() || map.len() > MAX_ENTRIES {
                return Err(invalid());
            }
        }
        // A single pass handles every alias, including names renamed since SET.
        if !linked.is_empty() {
            for entry in map.values_mut() {
                if let Some(last) = entry.link_group.and_then(|id| linked.get(&id)) {
                    *entry = last.clone();
                }
            }
        }
        Ok(valid as u64)
    }

    fn append_wal(&self, payload: &[u8]) -> io::Result<()> {
        if self.wal.lock().unwrap().size_bytes >= WAL_COMPACT_THRESHOLD_BYTES {
            self.compact_locked()?;
        }
        let mut wal = self.wal.lock().unwrap();
        if wal.failed {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        let seq = wal.sequence.checked_add(1).ok_or_else(invalid)?;
        let mut frame = vec![0u8; 8];
        frame.extend_from_slice(&seq.to_le_bytes());
        frame.extend_from_slice(payload);
        let len = (frame.len() - 8) as u32;
        let crc = crc32_ieee(&frame[8..]);
        frame[..4].copy_from_slice(&len.to_le_bytes());
        frame[4..8].copy_from_slice(&crc.to_le_bytes());
        if let Err(err) = wal.file.write_all(&frame) {
            wal.failed = true;
            return Err(err);
        }
        wal.size_bytes += frame.len() as u64;
        wal.sequence = seq;
        Ok(())
    }

    /// Look up mutable per-instance metadata for `path`.
    pub fn get_upper(&self, path: &str) -> Option<VStatEntry> {
        let key = normalize_rel_path(path);
        self.upper_meta.read().unwrap().get(key).cloned()
    }

    pub fn set_upper(&self, path: &str, entry: VStatEntry) -> io::Result<()> {
        self.update_upper(path, |e| *e = entry).map(|_| ())
    }

    /// Persist the source and its new alias in one frame. The group follows
    /// each path through rename and disappears with the final unlink.
    pub fn link_upper(&self, src: &str, dest: &str) -> io::Result<()> {
        let _guard = self.writer.lock().unwrap();
        check_path(src)?;
        check_path(dest)?;
        let mut entry = self.get_upper(src).ok_or_else(invalid)?;
        if self.upper_meta.read().unwrap().len() >= MAX_ENTRIES {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        if entry.link_group.is_none() {
            entry.link_group = Some(
                self.wal
                    .lock()
                    .unwrap()
                    .sequence
                    .checked_add(1)
                    .ok_or_else(invalid)?,
            );
        }
        let mut payload = vec![WAL_OP_LINK];
        encode_entry(&mut payload, src, &entry);
        encode_string(&mut payload, dest);
        self.append_wal(&payload)?;
        let mut map = self.upper_meta.write().unwrap();
        map.insert(src.into(), entry.clone());
        map.insert(dest.into(), entry);
        Ok(())
    }

    /// Read-modify-write an upper metadata entry atomically.
    pub fn update_upper<F>(&self, path: &str, mutate: F) -> io::Result<VStatEntry>
    where
        F: FnOnce(&mut VStatEntry),
    {
        let _guard = self.writer.lock().unwrap();
        let key = normalize_rel_path(path);
        check_path(key)?;
        let old = self.get_upper(key);
        if old.is_none() && self.upper_meta.read().unwrap().len() >= MAX_ENTRIES {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        let mut updated = old.unwrap_or_default();
        mutate(&mut updated);
        if let Some(target) = &updated.redirect {
            check_path(target)?;
        }
        let mut payload = vec![WAL_OP_SET];
        encode_entry(&mut payload, key, &updated);
        self.append_wal(&payload)?;
        let mut map = self.upper_meta.write().unwrap();
        if let Some(group) = updated.link_group {
            for entry in map.values_mut().filter(|e| e.link_group == Some(group)) {
                *entry = updated.clone();
            }
        }
        map.insert(key.into(), updated.clone());
        Ok(updated)
    }

    /// Remove exact path from upper metadata and persist DELETE record.
    pub fn delete_upper(&self, path: &str) -> io::Result<()> {
        let key = normalize_rel_path(path);
        let _guard = self.writer.lock().unwrap();
        check_path(key)?;
        if self.get_upper(key).is_none() {
            return Ok(());
        }
        let mut payload = Vec::with_capacity(8 + key.len());
        payload.push(WAL_OP_DELETE);
        encode_string(&mut payload, key);
        self.append_wal(&payload)?;
        self.upper_meta.write().unwrap().remove(key);
        Ok(())
    }

    /// Remove `prefix` and all descendants beneath `prefix/` from upper metadata.
    pub fn clear_prefix(&self, prefix: &str) -> io::Result<()> {
        let p = normalize_rel_path(prefix);
        let _guard = self.writer.lock().unwrap();
        check_path(p)?;
        let mut payload = Vec::with_capacity(8 + p.len());
        payload.push(WAL_OP_CLEAR_PREFIX);
        encode_string(&mut payload, p);
        self.append_wal(&payload)?;
        apply_clear_prefix(&mut self.upper_meta.write().unwrap(), p);
        Ok(())
    }

    /// Move `old_prefix` and all descendants beneath `old_prefix/` to `new_prefix`.
    pub fn rename_prefix(&self, old_prefix: &str, new_prefix: &str) -> io::Result<()> {
        let old_p = normalize_rel_path(old_prefix);
        let new_p = normalize_rel_path(new_prefix);
        if old_p == new_p {
            return Ok(());
        }
        let _guard = self.writer.lock().unwrap();
        check_path(old_p)?;
        check_path(new_p)?;
        let mut payload = Vec::with_capacity(16 + old_p.len() + new_p.len());
        payload.push(WAL_OP_RENAME);
        encode_string(&mut payload, old_p);
        encode_string(&mut payload, new_p);
        self.append_wal(&payload)?;
        apply_rename_prefix(&mut self.upper_meta.write().unwrap(), old_p, new_p);
        Ok(())
    }

    /// Write an atomic compacted snapshot (`vstat.snap`) and truncate `vstat.wal`.
    fn compact_locked(&self) -> io::Result<()> {
        let mut wal = self.wal.lock().unwrap();
        if wal.failed {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        let snapshot = self.upper_meta.read().unwrap();

        let mut buf = Vec::with_capacity(SNAP_MAGIC.len() + 8 + snapshot.len() * 48);
        buf.extend_from_slice(SNAP_MAGIC);
        buf.extend_from_slice(&wal.sequence.to_le_bytes());
        buf.extend_from_slice(&(snapshot.len() as u32).to_le_bytes());
        for (path, entry) in snapshot.iter() {
            encode_entry(&mut buf, path, entry);
        }
        let crc = crc32_ieee(&buf);
        buf.extend_from_slice(&crc.to_le_bytes());

        drop(snapshot);
        if buf.len() as u64 > MAX_METADATA_BYTES {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        let dir_fd = self.meta_dir.as_raw_fd();

        // Write snapshot to temp file, fdatasync, then atomic rename over vstat.snap.
        unlink_at(dir_fd, SNAP_TMP_FILENAME);
        let mut tmp = open_file_at(
            dir_fd,
            SNAP_TMP_FILENAME,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW,
            0o660,
        )?;
        fchmod_fd(tmp.as_raw_fd(), 0o660);
        if let Err(e) = tmp.write_all(&buf).and_then(|_| tmp.sync_data()) {
            drop(tmp);
            unlink_at(dir_fd, SNAP_TMP_FILENAME);
            return Err(e);
        }
        drop(tmp);
        rename_at(dir_fd, SNAP_TMP_FILENAME, SNAP_FILENAME)?;
        self.meta_dir.sync_all()?;
        // Truncate WAL now that snapshot durably holds all state.
        wal.file.set_len(0)?;
        wal.file.sync_data()?;
        wal.size_bytes = 0;

        Ok(())
    }

    pub fn sync(&self) -> io::Result<()> {
        let wal = self.wal.lock().unwrap();
        if wal.failed {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        wal.file.sync_data()
    }
    #[cfg(test)]
    fn flush_and_compact(&self) -> io::Result<()> {
        let _guard = self.writer.lock().unwrap();
        self.compact_locked()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn make_temp_dir(label: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!(
            "sandswap-vstat-{}-{}-{}",
            label,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&base).unwrap();
        base
    }

    fn open_dir(p: &PathBuf) -> File {
        let c = CString::new(p.to_str().unwrap()).unwrap();
        let fd = unsafe {
            libc::openat(
                libc::AT_FDCWD,
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        assert!(fd >= 0);
        unsafe { File::from_raw_fd(fd) }
    }

    #[test]
    fn vstat_wal_replay_and_compaction_roundtrip() {
        let dir = make_temp_dir("roundtrip");
        let meta = dir.join("meta");
        fs::create_dir_all(&meta).unwrap();

        {
            let store = VStatStore::open(open_dir(&meta)).unwrap();
            store
                .set_upper(
                    "var/lib/apt/lists/partial",
                    VStatEntry {
                        uid: Some(105),
                        gid: Some(0),
                        mode: Some(0o700),
                        ..Default::default()
                    },
                )
                .unwrap();
            store
                .set_upper(
                    "etc/olddir",
                    VStatEntry {
                        uid: Some(0),
                        gid: Some(0),
                        mode: Some(0o755),
                        redirect: Some("etc/orig".to_string()),
                        opaque: true,
                        ..Default::default()
                    },
                )
                .unwrap();
            store
                .set_upper(
                    "etc/olddir/sub.conf",
                    VStatEntry {
                        uid: Some(33),
                        gid: Some(33),
                        mode: Some(0o640),
                        ..Default::default()
                    },
                )
                .unwrap();
            store.rename_prefix("etc/olddir", "etc/newdir").unwrap();
            store.delete_upper("nonexistent").unwrap();
        }

        // Reopen BEFORE compaction — verifies WAL replay.
        {
            let store = VStatStore::open(open_dir(&meta)).unwrap();
            assert!(store.get_upper("etc/olddir").is_none());
            assert!(store.get_upper("etc/olddir/sub.conf").is_none());
            let newdir = store.get_upper("etc/newdir").unwrap();
            assert_eq!(newdir.redirect.as_deref(), Some("etc/orig"));
            assert!(newdir.opaque);
            let sub = store.get_upper("etc/newdir/sub.conf").unwrap();
            assert_eq!(sub.uid, Some(33));
            assert_eq!(sub.mode, Some(0o640));

            // Compact into vstat.snap and truncate WAL.
            store.flush_and_compact().unwrap();
            assert_eq!(fs::metadata(meta.join(WAL_FILENAME)).unwrap().len(), 0);
            assert!(fs::metadata(meta.join(SNAP_FILENAME)).unwrap().len() > 0);
        }

        // Append truncated garbage to WAL to test crash tolerance.
        {
            let mut f = fs::OpenOptions::new()
                .append(true)
                .open(meta.join(WAL_FILENAME))
                .unwrap();
            f.write_all(&[0xFF, 0x00, 0x11, 0x22, 0x33]).unwrap();
        }

        // Reopen AFTER compaction + corrupt WAL tail — snapshot entries survive!
        {
            let store = VStatStore::open(open_dir(&meta)).unwrap();
            let apt = store.get_upper("var/lib/apt/lists/partial").unwrap();
            assert_eq!(apt.uid, Some(105));
            assert_eq!(apt.mode, Some(0o700));
            let sub = store.get_upper("etc/newdir/sub.conf").unwrap();
            assert_eq!(sub.gid, Some(33));
            store
                .update_upper("after/crash", |e| e.uid = Some(9))
                .unwrap();
        }
        let store = VStatStore::open(open_dir(&meta)).unwrap();
        assert_eq!(store.get_upper("after/crash").unwrap().uid, Some(9));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reject_corrupt_frames_and_unsafe_redirects() {
        let dir = make_temp_dir("corrupt");
        {
            let store = VStatStore::open(open_dir(&dir)).unwrap();
            assert!(store
                .update_upper("a", |e| e.redirect = Some("../escape".into()))
                .is_err());
            assert!(store.get_upper("a").is_none());
            store.update_upper("a", |e| e.uid = Some(7)).unwrap();
        }
        let path = dir.join(WAL_FILENAME);
        let mut bytes = fs::read(&path).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        fs::write(path, bytes).unwrap();
        assert!(VStatStore::open(open_dir(&dir)).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn compact_while_updating_preserves_acknowledged_entries() {
        let dir = make_temp_dir("concurrent");
        let store = VStatStore::open(open_dir(&dir)).unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for i in 0..128 {
                    store
                        .update_upper(&format!("file{}", i), |e| e.uid = Some(i))
                        .unwrap();
                }
            });
            for _ in 0..8 {
                store.flush_and_compact().unwrap();
            }
        });
        drop(store);
        let store = VStatStore::open(open_dir(&dir)).unwrap();
        for i in 0..128 {
            assert_eq!(store.get_upper(&format!("file{}", i)).unwrap().uid, Some(i));
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
