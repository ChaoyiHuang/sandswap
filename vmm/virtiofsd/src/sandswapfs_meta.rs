// SPDX-License-Identifier: BUSL-1.1

//! Indexed snapshots for the per-volume virtual metadata log.
//!
//! The index and WAL are read on attach. Each sorted page is verified and
//! decoded on first access, including access by WAL replay. The overlay lock
//! serializes all access; a cloned snapshot fd pins the inode across renames.

use super::*;
use std::cell::OnceCell;
use std::collections::BTreeMap;
use std::io::{Seek, SeekFrom};

pub(super) const INDEX_MAGIC: &[u8; 8] = b"SSWMETA2";
const PAGE_ENTRIES: usize = 256;
// Index length, then (first key, encoded length, xattr bytes, CRC) per page.
// A page's count is implicit in its ordinal and the header's live count.
pub(super) const MAX_INDEX_BYTES: usize =
    4 + MAX_META_ENTRIES.div_ceil(PAGE_ENTRIES) * (MAX_PATH_LEN + 16);

pub(super) fn indexed_header(len: u64, count: u32, index: &[u8]) -> [u8; META_HEADER_LEN] {
    let mut header = encode_meta_header(len, count, index);
    header[..8].copy_from_slice(INDEX_MAGIC);
    let crc = crc32_ieee(&header[..24]);
    header[24..].copy_from_slice(&crc.to_le_bytes());
    header
}

type Entries = BTreeMap<Vec<u8>, Override>;

struct Page {
    first: Vec<u8>,
    offset: u64,
    len: usize,
    count: usize,
    xattrs: usize,
    crc: u32,
    entries: OnceCell<Entries>,
    // Replacements cannot change the page's encoded size or path count.
    // Validate the field-presence precondition when decoding the page.
    pending: Vec<(Vec<u8>, Fields)>,
}

#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Usage {
    pub(super) paths: usize,
    pub(super) bytes: usize,
    pub(super) xattrs: usize,
}

impl Usage {
    // Must match encode_snapshot_entry, including the optional list counts.
    fn entry(path: &[u8], ov: &Override) -> Self {
        let xattrs = override_xattr_bytes(ov);
        let words = ov.uid.is_some() as usize
            + ov.gid.is_some() as usize
            + ov.mode.is_some() as usize
            + !ov.xattrs.is_empty() as usize
            + !ov.xattr_removed.is_empty() as usize;
        Self {
            paths: 1,
            bytes: 5
                + path.len()
                + 4 * words
                + xattrs
                + ov.redirect.as_ref().map_or(0, |v| 4 + v.len()),
            xattrs,
        }
    }

    fn check(&self) -> io::Result<()> {
        if self.paths > MAX_META_ENTRIES
            || self.bytes > MAX_SNAPSHOT_BYTES as usize
            || self.xattrs > MAX_XATTR_BYTES
        {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        Ok(())
    }
}

// A cloned fsync handle may finish outside the overlay lock. Keep the
// first error with its activation, including across a snapshot replacement.
#[derive(Clone, Default)]
pub(super) struct Health(Arc<std::sync::atomic::AtomicI32>);

impl Health {
    pub(super) fn check(&self) -> io::Result<()> {
        match self.0.load(Ordering::Acquire) {
            0 => Ok(()),
            errno => Err(io::Error::from_raw_os_error(errno)),
        }
    }

    pub(super) fn fail(&self, e: io::Error) -> io::Error {
        let errno = e.raw_os_error().unwrap_or(libc::EIO);
        let _ = self
            .0
            .compare_exchange(0, errno, Ordering::AcqRel, Ordering::Acquire);
        e
    }

    pub(super) fn sync(&self, file: &File) -> io::Result<()> {
        file.sync_data().map_err(|e| self.fail(e))?;
        self.check()
    }
}

pub(super) struct OverrideTable {
    pub(super) health: Health,
    file: Option<File>,
    pages: Vec<Page>,
    pub(super) usage: Usage,
}

pub(super) struct LoadedMeta {
    pub(super) overrides: OverrideTable,
    pub(super) appended: u64,
    pub(super) truncate_to: Option<u64>,
    pub(super) initialized: bool,
    pub(super) legacy: bool,
    pub(super) replay_work: usize,
}

fn region(mut file: &File, offset: u64, len: usize) -> io::Result<Vec<u8>> {
    // The append handle is O_APPEND. Seek + read are already in the
    // virtio-fs worker's syscall allowlist, unlike pread64.
    file.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0; len];
    file.read_exact(&mut buf)?;
    Ok(buf)
}

impl OverrideTable {
    fn resident(entries: Entries, bytes: usize, xattrs: usize) -> Self {
        let paths = entries.len();
        Self {
            health: Health::default(),
            file: None,
            usage: Usage {
                paths,
                bytes,
                xattrs,
            },
            pages: vec![Page {
                first: Vec::new(),
                offset: 0,
                len: 0,
                count: 0,
                xattrs: 0,
                crc: 0,
                entries: OnceCell::from(entries),
                pending: Vec::new(),
            }],
        }
    }

    fn indexed(file: &File, size: usize, count: usize, crc: u32) -> io::Result<Self> {
        if size == 0 && count == 0 && crc == crc32_ieee(&[]) {
            return Ok(Self::resident(Entries::new(), 0, 0));
        }
        if size < 4 || size > MAX_SNAPSHOT_BYTES as usize + MAX_INDEX_BYTES {
            return Err(invalid_meta("invalid indexed snapshot length"));
        }
        let start = META_HEADER_LEN as u64;
        let prefix = region(file, start, 4)?;
        let mut prefix_off = 0;
        let n = read_u32_le(&prefix, &mut prefix_off)? as usize;
        let blocks = count.div_ceil(PAGE_ENTRIES);
        if n < 4 + blocks * 16
            || n > (4 + blocks * (16 + MAX_PATH_LEN)).min(size)
            || size - n > MAX_SNAPSHOT_BYTES as usize
        {
            return Err(invalid_meta("invalid metadata index length"));
        }
        let index = region(file, start, n)?;
        if crc32_ieee(&index) != crc {
            return Err(invalid_meta("metadata index CRC mismatch"));
        }
        let mut pages: Vec<Page> = Vec::with_capacity(blocks);
        let mut off = 4;
        let mut offset = n;
        let mut xattrs = 0;
        for i in 0..blocks {
            let first = read_bytes(&index, &mut off, MAX_PATH_LEN)?;
            let len = read_u32_le(&index, &mut off)? as usize;
            let xa = read_u32_le(&index, &mut off)? as usize;
            let page_crc = read_u32_le(&index, &mut off)?;
            let entries = (count - i * PAGE_ENTRIES).min(PAGE_ENTRIES);
            // Bound allocations even for a forged, CRC-consistent index.
            if !valid_meta_path(first)
                || pages.last().is_some_and(|p| p.first.as_slice() >= first)
                || xa > MAX_XATTR_BYTES - xattrs
                || len > size - offset
                || len < 5 * entries + xa
                || len > (2 * MAX_PATH_LEN + 29) * entries + xa
            {
                return Err(invalid_meta("invalid metadata page descriptor"));
            }
            pages.push(Page {
                first: first.to_vec(),
                offset: start + offset as u64,
                len,
                count: entries,
                xattrs: xa,
                crc: page_crc,
                entries: OnceCell::new(),
                pending: Vec::new(),
            });
            offset += len;
            xattrs += xa;
        }
        if off != n || offset != size {
            return Err(invalid_meta("inconsistent metadata page lengths"));
        }
        if count == 0 {
            return Ok(Self::resident(Entries::new(), 0, 0));
        }
        Ok(Self {
            health: Health::default(),
            file: Some(file.try_clone()?),
            pages,
            usage: Usage {
                paths: count,
                bytes: size - n,
                xattrs,
            },
        })
    }

    fn slot(&self, key: &[u8]) -> usize {
        self.pages
            .partition_point(|p| p.first.as_slice() <= key)
            .saturating_sub(1)
    }

    fn page(&self, i: usize) -> io::Result<&Entries> {
        let p = &self.pages[i];
        if let Some(data) = p.entries.get() {
            return Ok(data);
        }
        let buf = self.read_pages(p.offset, p.len)?;
        let entries = self.decode_page(i, &buf).map_err(|e| self.health.fail(e))?;
        Ok(p.entries.get_or_init(|| entries))
    }

    fn read_pages(&self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        let file = self
            .file
            .as_ref()
            .ok_or_else(|| invalid_meta("missing snapshot"))?;
        region(file, offset, len).map_err(|e| self.health.fail(e))
    }

    fn decode_page(&self, i: usize, buf: &[u8]) -> io::Result<Entries> {
        let p = &self.pages[i];
        if crc32_ieee(buf) != p.crc {
            return Err(invalid_meta("metadata page CRC mismatch"));
        }
        let mut entries = Entries::new();
        let mut off = 0;
        let mut xa = 0;
        for j in 0..p.count {
            let (path, ov) = decode_snapshot_entry(buf, &mut off, &mut xa)?;
            if (j == 0 && path != p.first)
                || entries.last_key_value().is_some_and(|(k, _)| *k >= path)
                || self.pages.get(i + 1).is_some_and(|next| path >= next.first)
            {
                return Err(invalid_meta("metadata page key out of range"));
            }
            entries.insert(path, ov);
        }
        if off != buf.len() || xa != p.xattrs {
            return Err(invalid_meta("metadata page totals mismatch"));
        }
        for (key, fields) in &p.pending {
            fields.replace(entries.get_mut(key))?;
        }
        Ok(entries)
    }

    pub(super) fn get(&self, key: &[u8]) -> io::Result<Option<&Override>> {
        Ok(self.page(self.slot(key))?.get(key))
    }

    #[cfg(test)]
    pub(super) fn resident_pages(&self) -> usize {
        self.pages
            .iter()
            .filter(|p| p.entries.get().is_some())
            .count()
    }

    fn subtree(&self, path: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        let mut keys = Vec::new();
        if self.get(path)?.is_some() {
            keys.push(path.to_vec());
        }
        let lo = [path, b"/"].concat();
        let hi = [path, b"0"].concat(); // '/' + 1
        for i in self.slot(&lo)..=self.slot(&hi) {
            keys.extend(
                self.page(i)?
                    .range(lo.clone()..hi.clone())
                    .map(|(k, _)| k.clone()),
            );
        }
        Ok(keys)
    }

    pub(super) fn snapshot(&self) -> io::Result<([u8; META_HEADER_LEN], Vec<u8>, Vec<u8>)> {
        let mut index = vec![0; 4];
        let mut body = Vec::with_capacity(self.usage.bytes);
        let mut start = 0;
        let mut xa = 0;
        let mut seen = 0;
        let mut xattrs = 0;
        // Read adjacent pages in bounded runs on shared storage. Even for
        // a cold snapshot keep only one decoded scratch page at a time.
        let last = self.pages.last().expect("nonempty page directory");
        let end = last.offset + last.len as u64;
        let mut window = Vec::new();
        let mut base = 0;
        for (i, p) in self.pages.iter().enumerate() {
            let scratch;
            let entries = match p.entries.get() {
                Some(entries) => entries,
                None => {
                    if p.offset + p.len as u64 > base + window.len() as u64 {
                        base = p.offset;
                        let len = p.len.max(1 << 20).min((end - base) as usize);
                        window = self.read_pages(base, len)?;
                    }
                    let pos = (p.offset - base) as usize;
                    scratch = self
                        .decode_page(i, &window[pos..pos + p.len])
                        .map_err(|e| self.health.fail(e))?;
                    &scratch
                }
            };
            for (path, ov) in entries {
                if seen % PAGE_ENTRIES == 0 {
                    put_bytes(&mut index, path);
                    start = body.len();
                    xa = 0;
                }
                encode_snapshot_entry(&mut body, path, ov);
                xa += override_xattr_bytes(ov);
                seen += 1;
                if seen % PAGE_ENTRIES == 0 || seen == self.usage.paths {
                    put_u32(&mut index, (body.len() - start) as u32);
                    xattrs += xa;
                    put_u32(&mut index, xa as u32);
                    put_u32(&mut index, crc32_ieee(&body[start..]));
                }
            }
        }
        if seen != self.usage.paths || body.len() != self.usage.bytes || xattrs != self.usage.xattrs
        {
            return Err(invalid_meta("inconsistent live metadata size"));
        }
        let n = index.len() as u32;
        index[..4].copy_from_slice(&n.to_le_bytes());
        let header = indexed_header((index.len() + body.len()) as u64, seen as u32, &index);
        Ok((header, index, body))
    }
}

// Move/copy are single CRC frames, even with many descendants or xattrs.
// Bound work as well as bytes: one small move can touch the whole snapshot.
pub(super) const WAL_MOVE: u8 = 6;
pub(super) const WAL_LINK: u8 = 7;
pub(super) const WAL_FORGET_XATTR: u8 = 8;
pub(super) const WAL_REPLACE_META: u8 = 9;
pub(super) const MAX_REPLAY_WORK: usize = 4 * MAX_SNAPSHOT_BYTES as usize;

pub(super) struct Change {
    edits: Edits,
    usage: Usage,
    pub(super) work: usize,
}

fn read_path<'a>(buf: &'a [u8], off: &mut usize) -> io::Result<&'a [u8]> {
    let key = read_bytes(buf, off, MAX_PATH_LEN)?;
    if !valid_meta_path(key) {
        return Err(invalid_meta("invalid metadata path"));
    }
    Ok(key)
}

enum Edits {
    Field(Vec<u8>, Field),
    Tree(BTreeMap<Vec<u8>, Option<Override>>),
}

struct Fields {
    uid: Option<u32>,
    gid: Option<u32>,
    mode: Option<u32>,
}

impl Fields {
    fn added_bytes(&self, ov: &Override) -> usize {
        4 * ((self.uid.is_some() && ov.uid.is_none()) as usize
            + (self.gid.is_some() && ov.gid.is_none()) as usize
            + (self.mode.is_some() && ov.mode.is_none()) as usize)
    }

    fn apply(&self, ov: &mut Override) {
        ov.uid = self.uid.or(ov.uid);
        ov.gid = self.gid.or(ov.gid);
        ov.mode = self.mode.or(ov.mode);
    }

    fn replace(&self, existing: Option<&mut Override>) -> io::Result<()> {
        let ov = existing.ok_or_else(|| invalid_meta("missing metadata replacement key"))?;
        if self.added_bytes(ov) != 0 {
            return Err(invalid_meta("missing metadata replacement field"));
        }
        self.apply(ov);
        Ok(())
    }
}

enum Field {
    Meta(Fields),
    Redirect(Vec<u8>),
    Set(Vec<u8>, Vec<u8>),
    Remove(Vec<u8>, bool), // keep a mask only for a real lower xattr
}

impl Field {
    fn decode(payload: &[u8], off: &mut usize) -> io::Result<Self> {
        let field = match payload[0] {
            WAL_SET_META | WAL_REPLACE_META => {
                let (uid, gid, mode) = decode_meta_fields(payload, off)?;
                Self::Meta(Fields { uid, gid, mode })
            }
            WAL_SET_XATTR | WAL_REMOVE_XATTR | WAL_FORGET_XATTR => {
                let name = read_bytes(payload, off, MAX_XATTR_NAME)?;
                if !valid_meta_xattr_name(name) {
                    return Err(invalid_meta("invalid xattr name"));
                }
                if payload[0] == WAL_SET_XATTR {
                    let value = read_bytes(payload, off, MAX_XATTR_VALUE)?;
                    Self::Set(name.to_vec(), value.to_vec())
                } else {
                    Self::Remove(name.to_vec(), payload[0] == WAL_REMOVE_XATTR)
                }
            }
            WAL_REDIRECT => {
                let lower = read_path(payload, off)?;
                if !valid_redirect_target(lower) {
                    return Err(invalid_meta("invalid redirect target"));
                }
                Self::Redirect(lower.to_vec())
            }
            _ => return Err(invalid_meta("unknown metadata field operation")),
        };
        if *off != payload.len() {
            return Err(invalid_meta("trailing metadata field bytes"));
        }
        Ok(field)
    }

    // Price only the changed words and list prefixes. Neither chmod nor a
    // one-name xattr change scans or copies unrelated attribute values.
    fn price(&self, key: &[u8], old: Option<&Override>, mut usage: Usage) -> io::Result<Usage> {
        let empty = Override::default();
        if old.is_none() {
            usage.paths += 1;
            usage.bytes += 5 + key.len();
        }
        let ov = old.unwrap_or(&empty);
        match self {
            Self::Meta(fields) => usage.bytes += fields.added_bytes(ov),
            Self::Redirect(path) => {
                usage.bytes += 4 + path.len();
                usage.bytes -= ov.redirect.as_ref().map_or(0, |p| 4 + p.len());
            }
            Self::Set(name, _) | Self::Remove(name, _) => {
                let old_value = ov.xattrs.get(name);
                let masked = ov.xattr_removed.contains(name);
                let mut values = ov.xattrs.len() - old_value.is_some() as usize;
                let mut masks = ov.xattr_removed.len() - masked as usize;
                let before = old_value.map_or(0, |v| xattr_entry_bytes(name, v))
                    + if masked { 4 + name.len() } else { 0 };
                let after = match self {
                    Self::Set(_, value) => {
                        values += 1;
                        xattr_entry_bytes(name, value)
                    }
                    Self::Remove(_, true) => {
                        masks += 1;
                        4 + name.len()
                    }
                    _ => {
                        if old_value.is_none() {
                            return Err(invalid_meta("missing virtual xattr"));
                        }
                        0
                    }
                };
                usage.xattrs = usage.xattrs - before + after;
                usage.bytes = usage.bytes - before + after;
                usage.bytes -=
                    4 * (!ov.xattrs.is_empty() as usize + !ov.xattr_removed.is_empty() as usize);
                usage.bytes += 4 * ((values != 0) as usize + (masks != 0) as usize);
                if values == 0
                    && masks == 0
                    && ov.uid.is_none()
                    && ov.gid.is_none()
                    && ov.mode.is_none()
                    && ov.redirect.is_none()
                {
                    usage.paths -= 1;
                    usage.bytes -= 5 + key.len();
                }
            }
        }
        usage.check()?;
        Ok(usage)
    }

    fn apply(self, ov: &mut Override) {
        match self {
            Self::Meta(f) => f.apply(ov),
            Self::Redirect(path) => ov.redirect = Some(path),
            Self::Set(name, value) => {
                ov.xattr_removed.remove(&name);
                ov.xattrs.insert(name, value);
            }
            Self::Remove(name, mask) => {
                ov.xattrs.remove(&name);
                if mask {
                    ov.xattr_removed.insert(name);
                }
            }
        }
    }
}

impl OverrideTable {
    // Legacy writers did not bound replay work. Apply their field records
    // in place, so repeated chmods on a file with large xattrs neither copy
    // those values nor cause an otherwise valid volume to be refused.
    fn replay_legacy(&mut self, payload: &[u8]) -> io::Result<()> {
        let mut off = 1;
        let key = read_path(payload, &mut off)?;
        let entries = self.pages[0]
            .entries
            .get_mut()
            .expect("resident legacy snapshot");
        if payload[0] == WAL_DELETE {
            entries.remove(key);
            let range = [key, b"/"].concat()..[key, b"0"].concat();
            while let Some((k, _)) = entries.range(range.clone()).next() {
                let k = k.clone();
                entries.remove(&k);
            }
        } else {
            if !matches!(
                payload[0],
                WAL_SET_META | WAL_REDIRECT | WAL_SET_XATTR | WAL_REMOVE_XATTR
            ) {
                return Err(invalid_meta("invalid legacy metadata operation"));
            }
            Field::decode(payload, &mut off)?.apply(entries.entry(key.to_vec()).or_default());
        }
        if off != payload.len() || entries.len() > MAX_META_ENTRIES {
            return Err(invalid_meta("invalid legacy metadata record"));
        }
        Ok(())
    }

    fn account_legacy(&mut self) -> io::Result<()> {
        // The original snapshot and WAL bounds limit temporary storage.
        // Charge the final state, including deletes, before it becomes visible.
        let mut usage = Usage::default();
        for (k, ov) in self.page(0)? {
            let cost = Usage::entry(k, ov);
            usage.paths += 1;
            usage.bytes += cost.bytes;
            usage.xattrs += cost.xattrs;
        }
        usage
            .check()
            .map_err(|_| invalid_meta("legacy metadata exceeds limits"))?;
        self.usage = usage;
        Ok(())
    }
}

impl OverrideTable {
    /// Decode and price the entire operation before touching either the upper
    /// namespace or the WAL. Use exactly the same rules during replay.
    pub(super) fn prepare(&self, payload: &[u8]) -> io::Result<Change> {
        let mut edits = BTreeMap::new();
        let mut off = 0;
        let op = read_u8(payload, &mut off)?;
        match op {
            WAL_SET_META | WAL_SET_XATTR | WAL_REMOVE_XATTR | WAL_FORGET_XATTR | WAL_REDIRECT => {
                let path = read_path(payload, &mut off)?;
                let field = Field::decode(payload, &mut off)?;
                let usage = field.price(path, self.get(path)?, self.usage)?;
                return Ok(Change {
                    edits: Edits::Field(path.to_vec(), field),
                    usage,
                    work: payload.len(),
                });
            }
            WAL_DELETE => {
                for k in self.subtree(read_path(payload, &mut off)?)? {
                    edits.insert(k, None);
                }
            }
            WAL_LINK => {
                let src = read_path(payload, &mut off)?;
                let dst = read_path(payload, &mut off)?;
                if src.is_empty()
                    || dst.is_empty()
                    || src == dst
                    || dst.starts_with(&[src, b"/"].concat())
                    || src.starts_with(&[dst, b"/"].concat())
                {
                    return Err(einval());
                }
                if let Some(ov) = self.get(src)? {
                    edits.insert(dst.to_vec(), Some(ov.clone()));
                }
            }
            WAL_MOVE => {
                let src = read_path(payload, &mut off)?;
                let dst = read_path(payload, &mut off)?;
                let redirect = read_path(payload, &mut off)?;
                let mode = read_u32_le(payload, &mut off)?;
                if src.is_empty()
                    || dst.is_empty()
                    || src == dst
                    || dst.starts_with(&[src, b"/"].concat())
                    || src.starts_with(&[dst, b"/"].concat())
                    || (!redirect.is_empty() && !valid_redirect_target(redirect))
                    || (mode != u32::MAX && (mode > 0o7777 || redirect.is_empty()))
                {
                    return Err(einval());
                }
                for k in self.subtree(dst)? {
                    edits.insert(k, None);
                }
                let moved = self.subtree(src)?;
                // Do not allocate all expanded keys before enforcing the
                // byte cap. A short prefix may become a multi-KiB path.
                if dst
                    .len()
                    .saturating_sub(src.len())
                    .saturating_mul(moved.len())
                    > MAX_SNAPSHOT_BYTES as usize
                {
                    return Err(io::Error::from_raw_os_error(libc::ENOSPC));
                }
                for from in moved {
                    let to = [dst, &from[src.len()..]].concat();
                    if to.len() > MAX_PATH_LEN {
                        return Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG));
                    }
                    edits.insert(to, self.get(&from)?.cloned());
                    edits.insert(from, None);
                }
                if !redirect.is_empty() {
                    let ov = edits
                        .entry(dst.to_vec())
                        .or_default()
                        .get_or_insert_with(Override::default);
                    ov.redirect = Some(redirect.to_vec());
                    if mode != u32::MAX {
                        ov.mode.get_or_insert(mode);
                    }
                }
            }
            _ => return Err(invalid_meta("unknown metadata WAL operation")),
        }
        if off != payload.len() {
            return Err(invalid_meta("trailing bytes in metadata record"));
        }
        let mut usage = self.usage;
        let mut work = 0;
        for (key, value) in &edits {
            if let Some(old) = self.get(key)? {
                let cost = Usage::entry(key, old);
                usage.paths -= 1;
                usage.bytes -= cost.bytes;
                usage.xattrs -= cost.xattrs;
                work += cost.bytes;
            }
            if let Some(new) = value {
                let cost = Usage::entry(key, new);
                usage.paths += 1;
                usage.bytes += cost.bytes;
                usage.xattrs += cost.xattrs;
                work += cost.bytes;
            }
        }
        usage.check()?;
        Ok(Change {
            edits: Edits::Tree(edits),
            usage,
            work,
        })
    }

    fn prepared_entries(&mut self, key: &[u8]) -> &mut Entries {
        let i = self.slot(key);
        self.pages[i].entries.get_mut().expect("prepared page")
    }

    pub(super) fn commit(&mut self, change: Change) {
        match change.edits {
            Edits::Field(key, field) => {
                if change.usage.paths < self.usage.paths {
                    self.prepared_entries(&key).remove(&key);
                } else {
                    field.apply(self.prepared_entries(&key).entry(key).or_default());
                }
            }
            Edits::Tree(edits) => {
                for (k, value) in edits {
                    let entries = self.prepared_entries(&k);
                    if let Some(ov) = value {
                        entries.insert(k, ov);
                    } else {
                        entries.remove(&k);
                    }
                }
            }
        }
        self.usage = change.usage;
    }

    pub(super) fn frame(&self, payload: &[u8], change: &Change) -> Vec<u8> {
        // SET_META is additive. Unchanged usage proves all requested words
        // already exist, so replay can defer them without guessing at quotas.
        if payload[0] == WAL_SET_META && change.usage == self.usage {
            let mut replacement = payload.to_vec();
            replacement[0] = WAL_REPLACE_META;
            encode_meta_frame(&replacement)
        } else {
            encode_meta_frame(payload)
        }
    }

    fn replay_replacement(&mut self, payload: &[u8]) -> io::Result<()> {
        let mut off = 1;
        let path = read_path(payload, &mut off)?;
        let Field::Meta(fields) = Field::decode(payload, &mut off)? else {
            return Err(invalid_meta("invalid replacement"));
        };
        let i = self.slot(path);
        let page = &mut self.pages[i];
        if let Some(entries) = page.entries.get_mut() {
            fields.replace(entries.get_mut(path))?;
        } else {
            page.pending.push((path.to_vec(), fields));
        }
        Ok(())
    }
}

pub(super) fn load_meta(file: &File) -> io::Result<LoadedMeta> {
    let len = file.metadata()?.len();
    if len > MAX_META_FILE_BYTES {
        return Err(invalid_meta("metadata file exceeds the load cap"));
    }
    let header = region(file, 0, len.min(META_HEADER_LEN as u64) as usize)?;
    if header.len() < META_HEADER_LEN {
        if !encode_meta_header(0, 0, &[]).starts_with(&header)
            && !indexed_header(0, 0, &[]).starts_with(&header)
        {
            return Err(invalid_meta("truncated metadata header"));
        }
        return Ok(LoadedMeta {
            overrides: OverrideTable::resident(Entries::new(), 0, 0),
            appended: 0,
            truncate_to: (len > 0).then_some(0),
            initialized: false,
            legacy: false,
            replay_work: 0,
        });
    }
    let indexed = &header[..8] == INDEX_MAGIC;
    if !indexed && &header[..8] != META_MAGIC {
        return Err(invalid_meta("unrecognized .sandswap-meta format"));
    }
    let mut off = 16;
    let mut raw_size = [0; 8];
    raw_size.copy_from_slice(&header[8..16]);
    let size = u64::from_le_bytes(raw_size);
    let count = read_u32_le(&header, &mut off)? as usize;
    let crc = read_u32_le(&header, &mut off)?;
    if crc32_ieee(&header[..24]) != read_u32_le(&header, &mut off)? {
        return Err(invalid_meta("metadata header CRC mismatch"));
    }
    if count > MAX_META_ENTRIES || size > len - META_HEADER_LEN as u64 {
        return Err(invalid_meta("invalid metadata snapshot bounds"));
    }
    let size = size as usize;
    let wal_start = META_HEADER_LEN + size;
    let wal_len = len as usize - wal_start;
    if wal_len > MAX_WAL_BYTES as usize + MAX_META_RECORD_BYTES + 8 {
        return Err(invalid_meta("metadata WAL exceeds the cap"));
    }
    let mut overrides = if indexed {
        OverrideTable::indexed(file, size, count, crc)?
    } else {
        // Existing SSWMETA1 snapshots have a single checksum and no index.
        // Validate them as a unit. The first mutation upgrades the file.
        if size > MAX_SNAPSHOT_BYTES as usize {
            return Err(invalid_meta("metadata snapshot exceeds the cap"));
        }
        let body = region(file, META_HEADER_LEN as u64, size)?;
        if crc32_ieee(&body) != crc {
            return Err(invalid_meta("metadata snapshot CRC mismatch"));
        }
        let mut entries = Entries::new();
        let (mut pos, mut xa) = (0, 0);
        for _ in 0..count {
            let (path, ov) = decode_snapshot_entry(&body, &mut pos, &mut xa)?;
            if entries.insert(path, ov).is_some() {
                return Err(invalid_meta("duplicate metadata path in snapshot"));
            }
        }
        if pos != size {
            return Err(invalid_meta("trailing bytes in metadata snapshot"));
        }
        OverrideTable::resident(entries, size, xa)
    };
    let wal = region(file, wal_start as u64, wal_len)?;
    let mut end = 0;
    let mut replay_work = 0;
    while wal.len() - end >= 8 {
        let mut pos = end;
        let n = read_u32_le(&wal, &mut pos)? as usize;
        let crc = read_u32_le(&wal, &mut pos)?;
        if n == 0 || n > MAX_META_RECORD_BYTES {
            return Err(invalid_meta("invalid metadata WAL frame length"));
        }
        let Some(payload) = wal.get(pos..pos + n) else {
            break;
        };
        if crc32_ieee(payload) != crc {
            return Err(invalid_meta("metadata WAL CRC mismatch"));
        }
        if !indexed {
            overrides.replay_legacy(payload)?;
            end = pos + n;
            continue;
        }
        if payload[0] == WAL_REPLACE_META {
            replay_work += payload.len();
            if replay_work > MAX_REPLAY_WORK {
                return Err(invalid_meta("excessive metadata WAL work"));
            }
            overrides.replay_replacement(payload)?;
            end = pos + n;
            continue;
        }
        let change = overrides.prepare(payload).map_err(|e| {
            if e.kind() == io::ErrorKind::InvalidData
                || matches!(
                    e.raw_os_error(),
                    Some(libc::ENOSPC | libc::EINVAL | libc::ENAMETOOLONG)
                )
            {
                invalid_meta("invalid metadata WAL change")
            } else {
                e
            }
        })?;
        replay_work += change.work;
        if replay_work > MAX_REPLAY_WORK {
            return Err(invalid_meta("excessive metadata WAL work"));
        }
        overrides.commit(change);
        end = pos + n;
    }
    if !indexed && end != 0 {
        overrides.account_legacy()?;
    }
    Ok(LoadedMeta {
        overrides,
        appended: end as u64,
        truncate_to: (end < wal.len()).then_some((wal_start + end) as u64),
        initialized: true,
        legacy: !indexed,
        replay_work,
    })
}

impl Change {
    pub(super) fn is_empty(&self) -> bool {
        matches!(&self.edits,Edits::Tree(edits) if edits.is_empty())
    }
}
