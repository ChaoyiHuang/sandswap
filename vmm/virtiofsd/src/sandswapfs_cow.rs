// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause
//
// Modified by Sandswap (c) 2026: copy-on-write B+tree metadata store for overlay-rw.

//! Copy-on-write B+tree metadata store for overlay-rw: double-buffered
//! headers, allocation bitmaps, ordered metadata/xattr trees, immutable xattr
//! blobs, cache-first reads, and background group commits.
use super::*;
use std::cell::RefCell;
use std::convert::TryInto;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::AtomicU64;
#[cfg(test)]
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, Sender};
use std::sync::Condvar;
use std::sync::Arc;
use std::thread::JoinHandle;

type CowMap<K, V> = HashMap<K, V>;
type CowSet<K> = HashSet<K>;

// 16 KiB keeps a full-width path-plus-xattr key (<= 4352 bytes) from collapsing
// internal-node fanout to one or two entries, so every split stays balanced.
pub(super) const COW_PAGE_SIZE: usize = 16 * 1024;
const COW_PAGE_HDR: usize = 24;
const COW_PAGE_PAYLOAD: usize = COW_PAGE_SIZE - COW_PAGE_HDR;
const COW_HDR_LEN: usize = 64;
const COW_HDR_A_OFF: u64 = 0;
const COW_HDR_B_OFF: u64 = 4096;
const COW_BITMAP_MAX_PAGES: usize = 65_536;
const COW_BITMAP_BYTES: usize = COW_BITMAP_MAX_PAGES / 8;
const COW_BITMAP_A_OFF: u64 = 8192;
const COW_BITMAP_B_OFF: u64 = 8192 + COW_BITMAP_BYTES as u64;
const COW_DATA_START: u64 = COW_BITMAP_B_OFF + COW_BITMAP_BYTES as u64;
// Magic identifies the store family and stays stable; the version field
// identifies the layout revision and changes only when the layout does.
pub(super) const COW_MAGIC: &[u8; 8] = b"SSWCOWMD";
pub(super) const COW_FORMAT_VERSION: u32 = 1;
const COW_PAGE_MAGIC: &[u8; 4] = b"SSWC";
// Group-commit budgets: mutations stay in memory and are committed by the
// background writer; only a hard memory budget applies backpressure.
const COW_DIRTY_SOFT_BYTES: usize = 32 << 20;
const COW_DIRTY_HARD_BYTES: usize = 64 << 20;
const COW_FLUSH_OPS: usize = 65_536;
const COW_RAW_CACHE_PAGES: usize = 4_096; // 64 MiB of raw pages
const COW_PATH_CACHE_ENTRIES: usize = 16_384;
const COW_PATH_CACHE_BYTES: usize = 8 << 20;
const COW_PAGE_META_LEAF: u8 = 1;
const COW_PAGE_META_INTERNAL: u8 = 2;
const COW_PAGE_XATTR_LEAF: u8 = 3;
const COW_PAGE_XATTR_INTERNAL: u8 = 4;
const COW_PAGE_BLOB: u8 = 5;
const COW_ROOT_NONE: u32 = u32::MAX;
const COW_CACHE_PAGES: usize = 512;
const COW_XATTR_INLINE_MAX: usize = 512;
const COW_COMMIT_RUN_BYTES: usize = 4 << 20;

#[derive(Clone, Debug, PartialEq, Eq)]
struct CowHeader {
    generation: u64,
    root_meta: u32,
    root_xattr: u32,
    next_page: u32,
    live_paths: u32,
    xattr_bytes: u64,
    meta_bytes: u64,
    flags: u32,
    bitmap_crc: u32,
    bitmap_copy: u8,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum CowTree {
    Meta,
    Xattr,
}

#[derive(Clone)]
enum CowPage {
    Leaf {
        tree: CowTree,
        entries: Vec<(Vec<u8>, Vec<u8>)>,
    },
    Internal {
        tree: CowTree,
        children: Vec<(Vec<u8>, u32)>,
    },
}

struct CowCache {
    pages: CowMap<u32, Arc<CowPage>>,
    order: VecDeque<u32>,
}

impl CowCache {
    fn new() -> Self {
        Self {
            pages: CowMap::default(),
            order: VecDeque::new(),
        }
    }

    fn get(&self, id: u32) -> Option<Arc<CowPage>> {
        self.pages.get(&id).cloned()
    }

    fn insert(&mut self, id: u32, page: Arc<CowPage>) {
        if self.pages.contains_key(&id) {
            self.pages.insert(id, page);
            return;
        }
        // Internal nodes are small in number and pin the tree top; keep them
        // resident instead of letting leaves evict them.
        if !matches!(&*page, CowPage::Internal { .. }) {
            while self.pages.len() >= COW_CACHE_PAGES {
                let Some(old) = self.order.pop_front() else {
                    break;
                };
                self.pages.remove(&old);
            }
            self.order.push_back(id);
        }
        self.pages.insert(id, page);
    }

    fn remove(&mut self, id: u32) -> Option<Arc<CowPage>> {
        self.pages.remove(&id)
    }
}

struct CowBlobCache {
    map: CowMap<u32, (u32, u32, Arc<Vec<u8>>)>,
    order: VecDeque<u32>,
    bytes: usize,
}

impl CowBlobCache {
    fn new() -> Self {
        Self {
            map: CowMap::with_capacity_and_hasher(128, Default::default()),
            order: VecDeque::new(),
            bytes: 0,
        }
    }

    fn get(&self, first: u32, len: u32, crc: u32) -> Option<Arc<Vec<u8>>> {
        self.map.get(&first).and_then(|(l, c, data)| {
            if *l == len && *c == crc {
                Some(data.clone())
            } else {
                None
            }
        })
    }

    fn remove(&mut self, first: u32) {
        if let Some((_, _, data)) = self.map.remove(&first) {
            self.bytes = self.bytes.saturating_sub(data.len());
            self.order.retain(|x| *x != first);
        }
    }

    fn insert(&mut self, first: u32, len: u32, crc: u32, data: Arc<Vec<u8>>) {
        if data.len() > MAX_XATTR_BYTES {
            return;
        }
        self.remove(first);
        while self.bytes.saturating_add(data.len()) > MAX_XATTR_BYTES {
            let Some(old) = self.order.pop_front() else {
                break;
            };
            if let Some((_, _, old_data)) = self.map.remove(&old) {
                self.bytes = self.bytes.saturating_sub(old_data.len());
            }
        }
        self.bytes = self.bytes.saturating_add(data.len());
        self.order.push_back(first);
        self.map.insert(first, (len, crc, data));
    }
}

struct CowRawCache {
    map: CowMap<u32, Arc<Vec<u8>>>,
    order: VecDeque<u32>,
}

impl CowRawCache {
    fn new() -> Self {
        Self {
            map: CowMap::with_capacity_and_hasher(COW_RAW_CACHE_PAGES, Default::default()),
            order: VecDeque::new(),
        }
    }

    fn get(&self, id: u32) -> Option<Arc<Vec<u8>>> {
        self.map.get(&id).cloned()
    }

    fn contains(&self, id: u32) -> bool {
        self.map.contains_key(&id)
    }

    fn insert(&mut self, id: u32, data: Arc<Vec<u8>>) {
        if self.map.contains_key(&id) {
            self.map.insert(id, data);
            return;
        }
        while self.map.len() >= COW_RAW_CACHE_PAGES {
            let Some(old) = self.order.pop_front() else {
                break;
            };
            self.map.remove(&old);
        }
        self.order.push_back(id);
        self.map.insert(id, data);
    }

    fn remove(&mut self, id: u32) {
        self.map.remove(&id);
    }
}

struct CowPathCache {
    map: CowMap<Vec<u8>, Option<MetaFields>>,
    order: VecDeque<Vec<u8>>,
    bytes: usize,
}

impl CowPathCache {
    fn new() -> Self {
        Self {
            map: CowMap::with_capacity_and_hasher(COW_PATH_CACHE_ENTRIES, Default::default()),
            order: VecDeque::new(),
            bytes: 0,
        }
    }

    fn entry_size(key: &[u8], value: &Option<MetaFields>) -> usize {
        key.len()
            + value
                .as_ref()
                .and_then(|m| m.redirect.as_ref())
                .map_or(0, |r| r.len())
            + 48
    }

    fn get(&self, key: &[u8]) -> Option<Option<MetaFields>> {
        self.map.get(key).cloned()
    }

    fn insert(&mut self, key: Vec<u8>, value: Option<MetaFields>) {
        if let Some(old) = self.map.get(&key) {
            let old_size = Self::entry_size(&key, old);
            self.bytes = self.bytes.saturating_sub(old_size);
            let size = Self::entry_size(&key, &value);
            self.bytes = self.bytes.saturating_add(size);
            self.map.insert(key, value);
            return;
        }
        let size = Self::entry_size(&key, &value);
        while !self.map.is_empty()
            && (self.map.len() >= COW_PATH_CACHE_ENTRIES
                || self.bytes.saturating_add(size) > COW_PATH_CACHE_BYTES)
        {
            let Some(old) = self.order.pop_front() else {
                break;
            };
            if let Some(removed) = self.map.remove(&old) {
                self.bytes = self
                    .bytes
                    .saturating_sub(Self::entry_size(&old, &removed));
            }
        }
        self.bytes = self.bytes.saturating_add(size);
        self.order.push_back(key.clone());
        self.map.insert(key, value);
    }

    fn remove(&mut self, key: &[u8]) {
        if let Some(old) = self.map.remove(key) {
            self.bytes = self
                .bytes
                .saturating_sub(Self::entry_size(key, &old));
        }
    }

    fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
        self.bytes = 0;
    }
}

#[allow(dead_code)]
#[derive(Default)]
struct CowIoStats {
    cache_hits: AtomicU64,
    raw_cache_hits: AtomicU64,
    remote_reads: AtomicU64,
    remote_read_bytes: AtomicU64,
    remote_write_calls: AtomicU64,
    remote_write_bytes: AtomicU64,
    commits: AtomicU64,
    committed_pages: AtomicU64,
}

impl CowIoStats {
    #[inline]
    fn add(_counter: &AtomicU64, _value: u64) {
        #[cfg(test)]
        _counter.fetch_add(_value, Ordering::Relaxed);
    }
}

#[derive(Default)]
struct CommitJob {
    seq: u64,
    tree_pages: Vec<(u32, Arc<CowPage>)>,
    blob_pages: Vec<(u32, Arc<Vec<u8>>)>,
    bitmap: Vec<u8>,
    bitmap_off: u64,
    header_off: u64,
    header_block: Vec<u8>,
    sync: bool,
    #[cfg(test)]
    io_delay_us: u64,
    #[cfg(test)]
    fail_stage: u8,
}

struct CommitDone {
    result: io::Result<()>,
    raw_pages: Vec<(u32, Arc<Vec<u8>>)>,
}

struct ReclaimWorker {
    tx: Option<Sender<Vec<Arc<CowPage>>>>,
    join: Option<JoinHandle<()>>,
}

impl ReclaimWorker {
    fn spawn() -> io::Result<Self> {
        let (tx, rx) = mpsc::channel::<Vec<Arc<CowPage>>>();
        let join = std::thread::Builder::new()
            .name("cow-meta-reclaim".into())
            .spawn(move || {
                while let Ok(pages) = rx.recv() {
                    for page in pages {
                        drop(page);
                    }
                }
            })?;
        Ok(Self {
            tx: Some(tx),
            join: Some(join),
        })
    }
}

impl Drop for ReclaimWorker {
    fn drop(&mut self) {
        drop(self.tx.take());
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

pub(super) struct CommitCompletion {
    state: std::sync::Mutex<CommitCompletionState>,
    cv: Condvar,
}

#[derive(Default)]
struct CommitCompletionState {
    done: Option<CommitDone>,
    completed_seq: u64,
}

impl CommitCompletion {
    fn new() -> Self {
        Self {
            state: std::sync::Mutex::new(CommitCompletionState::default()),
            cv: Condvar::new(),
        }
    }

    fn complete(&self, seq: u64, done: CommitDone) {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        st.completed_seq = st.completed_seq.max(seq);
        st.done = Some(done);
        drop(st);
        self.cv.notify_all();
    }

    fn take_done(&self) -> Option<CommitDone> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .done
            .take()
    }

    pub(super) fn wait_seq(&self, seq: u64) {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while st.completed_seq < seq {
            st = self
                .cv
                .wait(st)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }
}

pub(super) enum CowSyncStep {
    Wait { completion: Arc<CommitCompletion>, seq: u64 },
    Done,
}

struct CommitWorker {
    tx: Option<Sender<CommitJob>>,
    completion: Arc<CommitCompletion>,
    join: Option<JoinHandle<()>>,
}

impl CommitWorker {
    fn spawn(file: File, stats: Arc<CowIoStats>) -> io::Result<Self> {
        let (tx, rx) = mpsc::channel::<CommitJob>();
        let completion = Arc::new(CommitCompletion::new());
        let worker_completion = completion.clone();
        let join = std::thread::Builder::new()
            .name("cow-meta-writer".into())
            .spawn(move || {
                while let Ok(job) = rx.recv() {
                    #[cfg(test)]
                    set_cow_test_io_delay_us(job.io_delay_us);
                    let seq = job.seq;
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        Self::run_job(&file, &stats, job)
                    }));
                    #[cfg(test)]
                    set_cow_test_io_delay_us(0);
                    let (result, raw_pages) = match result {
                        Ok(Ok(raw_pages)) => (Ok(()), raw_pages),
                        Ok(Err(e)) => (Err(e), Vec::new()),
                        Err(_) => (
                            Err(io::Error::new(
                                io::ErrorKind::Other,
                                "COW metadata writer panicked",
                            )),
                            Vec::new(),
                        ),
                    };
                    worker_completion.complete(seq, CommitDone { result, raw_pages });
                }
            })?;
        Ok(Self {
            tx: Some(tx),
            completion,
            join: Some(join),
        })
    }

    fn run_job(
        file: &File,
        stats: &CowIoStats,
        job: CommitJob,
    ) -> io::Result<Vec<(u32, Arc<Vec<u8>>)>> {
        #[cfg(test)]
        if job.fail_stage == 1 {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "injected COW commit failure before data",
            ));
        }
        let mut tree_pages = job.tree_pages;
        let mut blob_pages = job.blob_pages;
        tree_pages.sort_unstable_by_key(|(id, _)| *id);
        blob_pages.sort_unstable_by_key(|(id, _)| *id);
        let total = tree_pages.len() + blob_pages.len();
        let mut raw_pages = Vec::with_capacity(total);
        let mut ti = 0usize;
        let mut bi = 0usize;
        while ti < tree_pages.len() || bi < blob_pages.len() {
            let mut run_id = None;
            let mut run_bytes = Vec::new();
            while run_bytes.len() < COW_COMMIT_RUN_BYTES && (ti < tree_pages.len() || bi < blob_pages.len()) {
                let next_id = match (tree_pages.get(ti), blob_pages.get(bi)) {
                    (Some((t, _)), Some((b, _))) => (*t).min(*b),
                    (Some((t, _)), None) => *t,
                    (None, Some((b, _))) => *b,
                    (None, None) => break,
                };
                if let Some(first) = run_id {
                    if next_id != first + (run_bytes.len() / COW_PAGE_SIZE) as u32 {
                        break;
                    }
                } else {
                    run_id = Some(next_id);
                }
                let raw = if ti < tree_pages.len()
                    && (bi >= blob_pages.len() || tree_pages[ti].0 < blob_pages[bi].0)
                {
                    let (id, page) = &tree_pages[ti];
                    debug_assert_eq!(*id, next_id);
                    ti += 1;
                    Arc::new(encode_cow_page(page)?)
                } else {
                    let (id, raw) = &blob_pages[bi];
                    debug_assert_eq!(*id, next_id);
                    bi += 1;
                    raw.clone()
                };
                run_bytes.extend_from_slice(&raw);
                raw_pages.push((next_id, raw));
            }
            let first_id = run_id.ok_or_else(|| invalid_meta("empty COW commit run"))?;
            let off = COW_DATA_START
                .checked_add(first_id as u64 * COW_PAGE_SIZE as u64)
                .ok_or_else(|| invalid_meta("COW page offset overflow"))?;
            cow_write_at(file, off, &run_bytes)?;
            CowIoStats::add(&stats.remote_write_calls, 1);
            CowIoStats::add(&stats.remote_write_bytes, run_bytes.len() as u64);
        }
        #[cfg(test)]
        if job.fail_stage == 2 {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "injected COW commit failure before bitmap",
            ));
        }
        if !job.bitmap.is_empty() {
            cow_write_at(file, job.bitmap_off, &job.bitmap)?;
            CowIoStats::add(&stats.remote_write_calls, 1);
            CowIoStats::add(&stats.remote_write_bytes, job.bitmap.len() as u64);
        }
        #[cfg(test)]
        if job.fail_stage == 3 {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "injected COW commit failure before header",
            ));
        }
        if !job.header_block.is_empty() {
            cow_write_at(file, job.header_off, &job.header_block)?;
            CowIoStats::add(&stats.remote_write_calls, 1);
            CowIoStats::add(&stats.remote_write_bytes, job.header_block.len() as u64);
        }
        #[cfg(test)]
        if job.fail_stage == 4 {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "injected COW commit failure before fsync",
            ));
        }
        if !job.header_block.is_empty() {
            CowIoStats::add(&stats.commits, 1);
            CowIoStats::add(&stats.committed_pages, raw_pages.len() as u64);
        }
        if job.sync {
            file.sync_data()?;
        }
        Ok(raw_pages)
    }
}

impl Drop for CommitWorker {
    fn drop(&mut self) {
        drop(self.tx.take());
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

#[cfg(test)]
thread_local! {
    static COW_TEST_IO_DELAY_US: std::cell::Cell<u64> = std::cell::Cell::new(0);
}

#[cfg(test)]
fn cow_test_delay() {
    let us = COW_TEST_IO_DELAY_US.with(|c| c.get());
    if us > 0 {
        std::thread::sleep(std::time::Duration::from_micros(us));
    }
}

#[cfg(test)]
pub(super) fn set_cow_test_io_delay_us(us: u64) {
    COW_TEST_IO_DELAY_US.with(|c| c.set(us));
}

#[cfg(test)]
fn cow_test_io_delay_us() -> u64 {
    COW_TEST_IO_DELAY_US.with(|c| c.get())
}

fn cow_file_len(f: &File) -> io::Result<u64> {
    let mut st: libc::stat64 = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(f.as_raw_fd(), &mut st as *mut libc::stat64 as *mut libc::stat) } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(st.st_size as u64)
}

fn cow_write_at(f: &File, off: u64, mut data: &[u8]) -> io::Result<()> {
    #[cfg(test)]
    cow_test_delay();
    let fd = f.as_raw_fd();
    let mut pos = off;
    while !data.is_empty() {
        let n = unsafe {
            libc::pwrite(
                fd,
                data.as_ptr() as *const libc::c_void,
                data.len(),
                pos as libc::off_t,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short COW metadata write"));
        }
        data = &data[n as usize..];
        pos += n as u64;
    }
    Ok(())
}

fn cow_read_at(f: &File, off: u64, mut buf: &mut [u8]) -> io::Result<()> {
    #[cfg(test)]
    cow_test_delay();
    let fd = f.as_raw_fd();
    let mut pos = off;
    while !buf.is_empty() {
        let n = unsafe {
            libc::pread(
                fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                pos as libc::off_t,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "short COW metadata read",
            ));
        }
        buf = &mut buf[n as usize..];
        pos += n as u64;
    }
    Ok(())
}

const fn make_crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if crc & 1 != 0 {
                crc = 0x82F6_3B78 ^ (crc >> 1);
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

const fn crc32c_slices() -> [[u32; 256]; 8] {
    let mut tables = [[0u32; 256]; 8];
    tables[0] = make_crc32c_table();
    let mut i = 1;
    while i < 8 {
        let mut b = 0;
        while b < 256 {
            let prev = tables[i - 1][b];
            tables[i][b] = (prev >> 8) ^ tables[0][(prev & 0xff) as usize];
            b += 1;
        }
        i += 1;
    }
    tables
}

static CRC32C_TABLES: [[u32; 256]; 8] = crc32c_slices();

fn cow_crc32_update_sw(mut crc: u32, mut data: &[u8]) -> u32 {
    let t = &CRC32C_TABLES;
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

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.2")]
unsafe fn cow_crc32_update_hw(mut crc: u32, data: &[u8]) -> u32 {
    use std::arch::x86_64::{_mm_crc32_u64, _mm_crc32_u8};
    let mut chunks = data.chunks_exact(8);
    for c in &mut chunks {
        let word = u64::from_le_bytes([
            c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7],
        ]);
        crc = _mm_crc32_u64(crc as u64, word) as u32;
    }
    for &b in chunks.remainder() {
        crc = _mm_crc32_u8(crc, b);
    }
    crc
}

fn cow_crc32_update(crc: u32, data: &[u8]) -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("sse4.2") {
            return unsafe { cow_crc32_update_hw(crc, data) };
        }
    }
    cow_crc32_update_sw(crc, data)
}

fn cow_crc32(data: &[u8]) -> u32 {
    !cow_crc32_update(0xFFFF_FFFF, data)
}

fn encode_cow_header(h: &CowHeader) -> [u8; COW_HDR_LEN] {
    let mut buf = [0u8; COW_HDR_LEN];
    buf[..8].copy_from_slice(COW_MAGIC);
    buf[8..12].copy_from_slice(&COW_FORMAT_VERSION.to_le_bytes());
    let raw_flags = h.flags | ((h.bitmap_copy as u32) << 1);
    buf[12..16].copy_from_slice(&raw_flags.to_le_bytes());
    buf[16..24].copy_from_slice(&h.generation.to_le_bytes());
    buf[24..28].copy_from_slice(&h.root_meta.to_le_bytes());
    buf[28..32].copy_from_slice(&h.root_xattr.to_le_bytes());
    buf[32..36].copy_from_slice(&h.next_page.to_le_bytes());
    buf[36..40].copy_from_slice(&h.live_paths.to_le_bytes());
    buf[40..48].copy_from_slice(&h.xattr_bytes.to_le_bytes());
    buf[48..56].copy_from_slice(&h.meta_bytes.to_le_bytes());
    buf[56..60].copy_from_slice(&h.bitmap_crc.to_le_bytes());
    let crc = cow_crc32(&buf[..60]);
    buf[60..64].copy_from_slice(&crc.to_le_bytes());
    buf
}

fn decode_cow_header(buf: &[u8], file_len: u64) -> io::Result<CowHeader> {
    if buf.len() < COW_HDR_LEN || &buf[..8] != COW_MAGIC {
        return Err(invalid_meta("unrecognized COW metadata header"));
    }
    let version = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    if version != COW_FORMAT_VERSION {
        return Err(invalid_meta("unsupported COW metadata version"));
    }
    let crc = u32::from_le_bytes([buf[60], buf[61], buf[62], buf[63]]);
    if cow_crc32(&buf[..60]) != crc {
        return Err(invalid_meta("COW metadata header CRC mismatch"));
    }
    let raw_flags = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
    if raw_flags & !(META_HDR_FLAG_REDIRECTS | 2) != 0 {
        return Err(invalid_meta("invalid COW metadata flags"));
    }
    let flags = raw_flags & META_HDR_FLAG_REDIRECTS;
    let bitmap_copy = ((raw_flags >> 1) & 1) as u8;
    let generation = u64::from_le_bytes(buf[16..24].try_into().unwrap());
    let root_meta = u32::from_le_bytes(buf[24..28].try_into().unwrap());
    let root_xattr = u32::from_le_bytes(buf[28..32].try_into().unwrap());
    let next_page = u32::from_le_bytes(buf[32..36].try_into().unwrap());
    let live_paths = u32::from_le_bytes(buf[36..40].try_into().unwrap());
    let xattr_bytes = u64::from_le_bytes(buf[40..48].try_into().unwrap());
    let meta_bytes = u64::from_le_bytes(buf[48..56].try_into().unwrap());
    let bitmap_crc = u32::from_le_bytes(buf[56..60].try_into().unwrap());
    if next_page as usize > COW_BITMAP_MAX_PAGES {
        return Err(invalid_meta("COW metadata page count exceeds cap"));
    }
    let max_file = COW_DATA_START.saturating_add(
        COW_BITMAP_MAX_PAGES as u64 * COW_PAGE_SIZE as u64,
    );
    if file_len < COW_HDR_B_OFF + COW_HDR_LEN as u64 || file_len > max_file {
        return Err(invalid_meta("COW metadata file length is out of range"));
    }
    if (root_meta != COW_ROOT_NONE && root_meta >= next_page)
        || (root_xattr != COW_ROOT_NONE && root_xattr >= next_page)
    {
        return Err(invalid_meta("COW metadata root page is out of range"));
    }
    if live_paths as usize > MAX_META_ENTRIES
        || xattr_bytes > MAX_XATTR_BYTES as u64
        || meta_bytes > MAX_SNAPSHOT_BYTES as u64
        || meta_bytes
            .checked_add(xattr_bytes)
            .map_or(true, |total| total > MAX_SNAPSHOT_BYTES as u64)
    {
        return Err(invalid_meta("COW metadata limits exceeded"));
    }
    Ok(CowHeader {
        generation,
        root_meta,
        root_xattr,
        next_page,
        live_paths,
        xattr_bytes,
        meta_bytes,
        flags,
        bitmap_crc,
        bitmap_copy,
    })
}

fn cow_leaf_update_fits(
    entries: &[(Vec<u8>, Vec<u8>)],
    idx: usize,
    new_len: usize,
) -> io::Result<bool> {
    if new_len > u16::MAX as usize {
        return Ok(false);
    }
    let mut off = COW_PAGE_HDR;
    for (j, (k, v)) in entries.iter().enumerate() {
        let vlen = if j == idx { new_len } else { v.len() };
        if k.len() > MAX_PATH_LEN + MAX_XATTR_NAME + 1 || vlen > u16::MAX as usize {
            return Err(invalid_meta("COW leaf entry too large"));
        }
        off = off.saturating_add(4 + k.len() + 4 + vlen);
        if off > COW_PAGE_SIZE {
            return Ok(false);
        }
    }
    Ok(true)
}

fn cow_page_fits(page: &CowPage) -> io::Result<bool> {
    let mut off = COW_PAGE_HDR;
    match page {
        CowPage::Leaf { entries, .. } => {
            if entries.len() > u16::MAX as usize {
                return Err(invalid_meta("COW page entry count overflow"));
            }
            for (k, v) in entries {
                if k.len() > MAX_PATH_LEN + MAX_XATTR_NAME + 1 || v.len() > u16::MAX as usize {
                    return Err(invalid_meta("COW leaf entry too large"));
                }
                off = off
                    .checked_add(4 + k.len() + 4 + v.len())
                    .ok_or_else(|| invalid_meta("COW leaf page overflow"))?;
                if off > COW_PAGE_SIZE {
                    return Ok(false);
                }
            }
        }
        CowPage::Internal { children, .. } => {
            if children.len() > u16::MAX as usize {
                return Err(invalid_meta("COW page entry count overflow"));
            }
            for (k, _) in children {
                if k.len() > MAX_PATH_LEN + MAX_XATTR_NAME + 1 {
                    return Err(invalid_meta("COW separator key too large"));
                }
                off = off
                    .checked_add(4 + k.len() + 4)
                    .ok_or_else(|| invalid_meta("COW internal page overflow"))?;
                if off > COW_PAGE_SIZE {
                    return Ok(false);
                }
            }
        }
    }
    Ok(true)
}

fn split_index_by_bytes<K, V>(
    entries: &[(K, V)],
    size: impl Fn(&K, &V) -> usize,
) -> io::Result<usize> {
    let cap = COW_PAGE_SIZE - COW_PAGE_HDR;
    let sizes: Vec<usize> = entries.iter().map(|(k, v)| size(k, v)).collect();
    let total: usize = sizes.iter().sum();
    let mut left = 0usize;
    let mut best: Option<(usize, usize)> = None;
    for mid in 1..entries.len() {
        left += sizes[mid - 1];
        let right = total.saturating_sub(left);
        if left <= cap && right <= cap {
            let diff = left.abs_diff(right);
            if best.map_or(true, |(d, _)| diff < d) {
                best = Some((diff, mid));
            }
        }
    }
    best.map(|(_, mid)| mid)
        .ok_or_else(|| invalid_meta("COW page entries cannot be split across two pages"))
}

fn encode_cow_page(page: &CowPage) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; COW_PAGE_SIZE];
    let (kind, count) = match page {
        CowPage::Leaf { tree, entries } => (
            match tree {
                CowTree::Meta => COW_PAGE_META_LEAF,
                CowTree::Xattr => COW_PAGE_XATTR_LEAF,
            },
            entries.len(),
        ),
        CowPage::Internal { tree, children } => (
            match tree {
                CowTree::Meta => COW_PAGE_META_INTERNAL,
                CowTree::Xattr => COW_PAGE_XATTR_INTERNAL,
            },
            children.len(),
        ),
    };
    if count > u16::MAX as usize {
        return Err(invalid_meta("COW page entry count overflow"));
    }
    buf[..4].copy_from_slice(COW_PAGE_MAGIC);
    buf[4] = kind;
    buf[6..8].copy_from_slice(&(count as u16).to_le_bytes());
    let mut off = COW_PAGE_HDR;
    match page {
        CowPage::Leaf { entries, .. } => {
            for (k, v) in entries {
                if k.len() > MAX_PATH_LEN + MAX_XATTR_NAME + 1 || v.len() > u16::MAX as usize {
                    return Err(invalid_meta("COW leaf entry too large"));
                }
                if off + 4 + k.len() + 4 + v.len() > COW_PAGE_SIZE {
                    return Err(invalid_meta("COW leaf page overflow"));
                }
                buf[off..off + 4].copy_from_slice(&(k.len() as u32).to_le_bytes());
                off += 4;
                buf[off..off + k.len()].copy_from_slice(k);
                off += k.len();
                buf[off..off + 4].copy_from_slice(&(v.len() as u32).to_le_bytes());
                off += 4;
                buf[off..off + v.len()].copy_from_slice(v);
                off += v.len();
            }
        }
        CowPage::Internal { children, .. } => {
            for (k, child) in children {
                if k.len() > MAX_PATH_LEN + MAX_XATTR_NAME + 1 {
                    return Err(invalid_meta("COW separator key too large"));
                }
                if off + 4 + k.len() + 4 > COW_PAGE_SIZE {
                    return Err(invalid_meta("COW internal page overflow"));
                }
                buf[off..off + 4].copy_from_slice(&(k.len() as u32).to_le_bytes());
                off += 4;
                buf[off..off + k.len()].copy_from_slice(k);
                off += k.len();
                buf[off..off + 4].copy_from_slice(&child.to_le_bytes());
                off += 4;
            }
        }
    }
    let crc = cow_crc32(&buf);
    buf[8..12].copy_from_slice(&crc.to_le_bytes());
    Ok(buf)
}

fn decode_cow_page(buf: &[u8]) -> io::Result<CowPage> {
    if buf.len() != COW_PAGE_SIZE || &buf[..4] != COW_PAGE_MAGIC {
        return Err(invalid_meta("unrecognized COW metadata page"));
    }
    let saved = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    let mut crc = cow_crc32_update(0xFFFF_FFFF, &buf[..8]);
    crc = cow_crc32_update(crc, &[0u8; 4]);
    crc = cow_crc32_update(crc, &buf[12..]);
    if !crc != saved {
        return Err(invalid_meta("COW metadata page CRC mismatch"));
    }
    let kind = buf[4];
    let count = u16::from_le_bytes([buf[6], buf[7]]) as usize;
    let tree = match kind {
        COW_PAGE_META_LEAF | COW_PAGE_META_INTERNAL => CowTree::Meta,
        COW_PAGE_XATTR_LEAF | COW_PAGE_XATTR_INTERNAL => CowTree::Xattr,
        _ => return Err(invalid_meta("unknown COW metadata page kind")),
    };
    let leaf = matches!(kind, COW_PAGE_META_LEAF | COW_PAGE_XATTR_LEAF);
    let mut off = COW_PAGE_HDR;
    let mut entries = Vec::with_capacity(count);
    let mut children = Vec::with_capacity(count);
    for i in 0..count {
        if off + 4 > COW_PAGE_SIZE {
            return Err(invalid_meta("truncated COW page key length"));
        }
        let klen = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        if klen > MAX_PATH_LEN + MAX_XATTR_NAME + 1 || off + klen > COW_PAGE_SIZE {
            return Err(invalid_meta("invalid COW page key length"));
        }
        let key = buf[off..off + klen].to_vec();
        off += klen;
        if leaf {
            if off + 4 > COW_PAGE_SIZE {
                return Err(invalid_meta("truncated COW page value length"));
            }
            let vlen = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
            off += 4;
            if vlen > u16::MAX as usize || off + vlen > COW_PAGE_SIZE {
                return Err(invalid_meta("invalid COW page value length"));
            }
            let val = buf[off..off + vlen].to_vec();
            off += vlen;
            if i > 0 && entries.last().map(|(k, _): &(Vec<u8>, Vec<u8>)| k >= &key).unwrap_or(false) {
                return Err(invalid_meta("COW leaf keys are not sorted"));
            }
            entries.push((key, val));
        } else {
            if off + 4 > COW_PAGE_SIZE {
                return Err(invalid_meta("truncated COW child pointer"));
            }
            let child = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
            off += 4;
            if i > 0 && children.last().map(|(k, _): &(Vec<u8>, u32)| k >= &key).unwrap_or(false) {
                return Err(invalid_meta("COW internal keys are not sorted"));
            }
            children.push((key, child));
        }
    }
    if leaf {
        Ok(CowPage::Leaf { tree, entries })
    } else {
        if children.is_empty() {
            return Err(invalid_meta("empty COW internal page"));
        }
        Ok(CowPage::Internal { tree, children })
    }
}

fn encode_blob_page(next: u32, data: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; COW_PAGE_SIZE];
    buf[..4].copy_from_slice(COW_PAGE_MAGIC);
    buf[4] = COW_PAGE_BLOB;
    buf[12..16].copy_from_slice(&next.to_le_bytes());
    if !data.is_empty() {
        buf[COW_PAGE_HDR..COW_PAGE_HDR + data.len()].copy_from_slice(data);
    }
    let crc = cow_crc32(&buf);
    buf[8..12].copy_from_slice(&crc.to_le_bytes());
    buf
}

fn encode_blob_page_contiguous(next: u32, data: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; COW_PAGE_SIZE];
    buf[..4].copy_from_slice(COW_PAGE_MAGIC);
    buf[4] = COW_PAGE_BLOB;
    buf[5] = 1; // contiguous extent: whole-value CRC covers the payload
    buf[12..16].copy_from_slice(&next.to_le_bytes());
    if !data.is_empty() {
        buf[COW_PAGE_HDR..COW_PAGE_HDR + data.len()].copy_from_slice(data);
    }
    buf
}

fn decode_blob_page(buf: &[u8]) -> io::Result<(u32, &[u8])> {
    if buf.len() != COW_PAGE_SIZE || &buf[..4] != COW_PAGE_MAGIC || buf[4] != COW_PAGE_BLOB {
        return Err(invalid_meta("unrecognized COW blob page"));
    }
    if buf[5] == 0 {
        let saved = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let mut crc = cow_crc32_update(0xFFFF_FFFF, &buf[..8]);
        crc = cow_crc32_update(crc, &[0u8; 4]);
        crc = cow_crc32_update(crc, &buf[12..]);
        if !crc != saved {
            return Err(invalid_meta("COW blob page CRC mismatch"));
        }
    } else if buf[5] != 1 {
        return Err(invalid_meta("invalid COW blob page flag"));
    }
    let next = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
    Ok((next, &buf[COW_PAGE_HDR..]))
}

#[derive(Clone)]
enum CowXattrVal {
    Inline(Vec<u8>),
    Blob {
        first: u32,
        len: u32,
        crc: u32,
        contiguous: bool,
        shared: bool,
    },
    Masked,
}

impl CowXattrVal {
    fn encode(&self) -> Vec<u8> {
        match self {
            CowXattrVal::Inline(v) => {
                let mut out = Vec::with_capacity(1 + v.len());
                out.push(0);
                out.extend_from_slice(v);
                out
            }
            CowXattrVal::Blob {
                first,
                len,
                crc,
                contiguous,
                shared,
            } => {
                let kind = match (*contiguous, *shared) {
                    (false, false) => 1,
                    (true, false) => 3,
                    (false, true) => 4,
                    (true, true) => 5,
                };
                let mut out = vec![kind];
                out.extend_from_slice(&first.to_le_bytes());
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(&crc.to_le_bytes());
                out
            }
            CowXattrVal::Masked => vec![2],
        }
    }

    fn decode(buf: &[u8]) -> io::Result<Self> {
        let Some(&kind) = buf.first() else {
            return Err(invalid_meta("empty COW xattr value"));
        };
        match kind {
            0 => {
                if buf.len() - 1 > COW_XATTR_INLINE_MAX {
                    return Err(invalid_meta("COW inline xattr too large"));
                }
                Ok(CowXattrVal::Inline(buf[1..].to_vec()))
            }
            1 | 3 | 4 | 5 => {
                if buf.len() != 13 {
                    return Err(invalid_meta("invalid COW blob reference"));
                }
                let len = u32::from_le_bytes(buf[5..9].try_into().unwrap());
                if len == 0 || len as usize > MAX_XATTR_VALUE {
                    return Err(invalid_meta("invalid COW blob length"));
                }
                Ok(CowXattrVal::Blob {
                    first: u32::from_le_bytes(buf[1..5].try_into().unwrap()),
                    len,
                    crc: u32::from_le_bytes(buf[9..13].try_into().unwrap()),
                    contiguous: kind == 3 || kind == 5,
                    shared: kind == 4 || kind == 5,
                })
            }
            2 => {
                if buf.len() != 1 {
                    return Err(invalid_meta("invalid COW masked xattr"));
                }
                Ok(CowXattrVal::Masked)
            }
            _ => Err(invalid_meta("unknown COW xattr value kind")),
        }
    }

    fn value_len(&self) -> usize {
        match self {
            CowXattrVal::Inline(v) => v.len(),
            CowXattrVal::Blob { len, .. } => *len as usize,
            CowXattrVal::Masked => 0,
        }
    }
}

fn xattr_tree_key(path: &[u8], name: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(path.len() + 1 + name.len());
    key.extend_from_slice(path);
    key.push(0);
    key.extend_from_slice(name);
    key
}

fn xattr_range_bounds(path: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut lo = Vec::with_capacity(path.len() + 1);
    lo.extend_from_slice(path);
    lo.push(0);
    let mut hi = Vec::with_capacity(path.len() + 1);
    hi.extend_from_slice(path);
    hi.push(1);
    (lo, hi)
}

fn prefix_upper(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut out = prefix.to_vec();
    while let Some(last) = out.pop() {
        if last != 0xff {
            out.push(last + 1);
            return Some(out);
        }
    }
    None
}

fn meta_range_bounds(rel: &[u8]) -> (Vec<u8>, Option<Vec<u8>>) {
    let mut child_prefix = rel.to_vec();
    child_prefix.push(b'/');
    (child_prefix, prefix_upper(rel))
}

fn cow_meta_entry_bytes(key: &[u8], raw: &[u8]) -> u64 {
    // Match the snapshot record footprint: fixed record header + path + meta.
    32u64
        .saturating_add(key.len() as u64)
        .saturating_add(raw.len() as u64)
}

fn cow_snapshot_within(meta_bytes: u64, xattr_bytes: u64) -> bool {
    meta_bytes
        .checked_add(xattr_bytes)
        .map_or(false, |total| total <= MAX_SNAPSHOT_BYTES as u64)
}

struct CowTxUndo {
    header: CowHeader,
    bitmap_was_none: bool,
    bitmap_dirty: bool,
    next_free_hint: usize,
    bitmap_bits: CowMap<u32, bool>,
    new_pages: CowMap<u32, bool>,
    dirty_old: CowMap<u32, Option<Arc<CowPage>>>,
    pending_blob_old: CowMap<u32, Option<Arc<Vec<u8>>>>,
    retired_len: usize,
    uncommitted_free: Option<Vec<u32>>,
    shared_refs_touched: bool,
    shared_refs_loaded: bool,
    header_dirty: bool,
    ops_since_flush: usize,
    commit_error: Option<i32>,
    write_seq: u64,
    inplace_undo: Vec<(u32, Vec<u8>, Vec<u8>)>,
}

pub(super) struct CowMetaStore {
    upper: File,
    file: File,
    header: CowHeader,
    header_copy: Option<u8>,
    cache: RefCell<CowCache>,
    raw_cache: RefCell<CowRawCache>,
    path_cache: RefCell<CowPathCache>,
    blob_cache: RefCell<CowBlobCache>,
    dirty: RefCell<CowMap<u32, Arc<CowPage>>>,
    pending_blob_raw: CowMap<u32, Arc<Vec<u8>>>,
    new_pages: CowSet<u32>,
    bitmap: Option<Vec<u8>>,
    bitmap_dirty: bool,
    next_free_hint: usize,
    retired: Vec<u32>,
    retired_set: CowSet<u32>,
    uncommitted_free: Vec<u32>,
    shared_refs: CowMap<u32, u32>,
    shared_refs_loaded: bool,
    header_dirty: bool,
    ops_since_flush: usize,
    write_seq: u64,
    committed_seq: u64,
    durable_seq: u64,
    inflight_covered: u64,
    inflight_sync: bool,
    worker: Option<CommitWorker>,
    stats: Arc<CowIoStats>,
    inflight: Option<u64>,
    inflight_pages: CowMap<u32, Arc<CowPage>>,
    inflight_blob_raw: CowMap<u32, Arc<Vec<u8>>>,
    inflight_ids: CowSet<u32>,
    inflight_free: Vec<u32>,
    pending_free: Vec<u32>,
    reclaimer: Option<ReclaimWorker>,
    commit_error: Option<i32>,
    read_error: std::cell::Cell<u8>,
    publication_pending: bool,
    job_seq: u64,
    tx: Option<CowTxUndo>,
    closed: bool,
    #[cfg(test)]
    fail_compaction: bool,
    #[cfg(test)]
    fail_commit_stage: u8,
    #[cfg(test)]
    fail_blob_write: bool,
}

impl CowMetaStore {
    pub(super) fn verify_clean_upper(upper: &File) -> io::Result<()> {
        match stat_at(upper, META_PENDING_NAME) {
            Err(e) if err_is(&e, libc::ENOENT) => Ok(()),
            Err(e) => Err(e),
            Ok(_) => Err(invalid_meta("unresolved overlay metadata publication")),
        }
    }

    pub(super) fn open(upper: &File) -> io::Result<Self> {
        Self::verify_clean_upper(upper)?;
        // The overlay's O_PATH descriptor pins the directory but cannot fsync it.
        let dir = open_in_root(upper, b"", libc::O_RDONLY | libc::O_DIRECTORY, None)?;
        let file = open_in_root(
            upper,
            META_NAME,
            libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW,
            Some(0o660),
        )?;
        Self::from_open_file(file, dir)
    }

    fn from_open_file(file: File, upper: File) -> io::Result<Self> {
        require_regular_file(&file)?;
        let len = cow_file_len(&file)?;
        let stats = Arc::new(CowIoStats::default());
        let (header, copy) = if len == 0 {
            let header = CowHeader {
                generation: 1,
                root_meta: COW_ROOT_NONE,
                root_xattr: COW_ROOT_NONE,
                next_page: 0,
                live_paths: 0,
                xattr_bytes: 0,
                meta_bytes: 0,
                flags: 0,
                bitmap_crc: 0,
                bitmap_copy: 0,
            };
            (header, None)
        } else {
            if len < COW_HDR_B_OFF + COW_HDR_LEN as u64 {
                return Err(invalid_meta("COW metadata headers are corrupt"));
            }
            let mut block = vec![0u8; COW_HDR_B_OFF as usize + COW_HDR_LEN];
            cow_read_at(&file, 0, &mut block)?;
            CowIoStats::add(&stats.remote_reads, 1);
            CowIoStats::add(&stats.remote_read_bytes, block.len() as u64);
            // Either slot may hold the last acknowledged chmod. A single
            // valid header cannot prove that it describes the latest state.
            let a = decode_cow_header(&block[..COW_HDR_LEN], len)?;
            let off = COW_HDR_B_OFF as usize;
            let b = decode_cow_header(&block[off..off + COW_HDR_LEN], len)?;
            if a.generation.abs_diff(b.generation) > 1 || (a.generation == b.generation && a != b) {
                return Err(invalid_meta("conflicting COW metadata headers"));
            }
            if a.generation >= b.generation {
                (a, Some(0u8))
            } else {
                (b, Some(1u8))
            }
        };
        let initial_next = header.next_page as usize;
        Ok(Self {
            upper,
            file,
            header,
            header_copy: copy,
            cache: RefCell::new(CowCache::new()),
            raw_cache: RefCell::new(CowRawCache::new()),
            path_cache: RefCell::new(CowPathCache::new()),
            blob_cache: RefCell::new(CowBlobCache::new()),
            dirty: RefCell::new(CowMap::default()),
            pending_blob_raw: CowMap::default(),
            new_pages: CowSet::default(),
            bitmap: None,
            bitmap_dirty: false,
            next_free_hint: initial_next,
            retired: Vec::new(),
            retired_set: CowSet::default(),
            uncommitted_free: Vec::new(),
            shared_refs: CowMap::default(),
            shared_refs_loaded: false,
            header_dirty: false,
            ops_since_flush: 0,
            write_seq: 0,
            committed_seq: 0,
            durable_seq: 0,
            inflight_covered: 0,
            inflight_sync: false,
            worker: None,
            stats,
            inflight: None,
            inflight_pages: CowMap::default(),
            inflight_blob_raw: CowMap::default(),
            inflight_ids: CowSet::default(),
            inflight_free: Vec::new(),
            pending_free: Vec::new(),
            reclaimer: None,
            commit_error: None,
            read_error: std::cell::Cell::new(0),
            publication_pending: false,
            job_seq: 0,
            tx: None,
            closed: false,
            #[cfg(test)]
            fail_compaction: false,
            #[cfg(test)]
            fail_commit_stage: 0,
            #[cfg(test)]
            fail_blob_write: false,
        })
    }

    #[cfg(test)]
    pub(super) fn set_fail_compaction_for_test(&mut self, fail: bool) {
        self.fail_compaction = fail;
    }

    #[cfg(test)]
    pub(super) fn set_fail_commit_stage_for_test(&mut self, stage: u8) {
        self.fail_commit_stage = stage;
    }

    #[cfg(test)]
    pub(super) fn set_fail_blob_write_for_test(&mut self, fail: bool) {
        self.fail_blob_write = fail;
    }

    #[cfg(test)]
    pub(super) fn corrupt_root_page_for_test(&self) -> io::Result<()> {
        let root = self.header.root_meta;
        if root == COW_ROOT_NONE {
            return Err(invalid_meta("no meta root to corrupt"));
        }
        let off = self.write_offset(root)?;
        let mut buf = vec![0u8; COW_PAGE_SIZE];
        cow_read_at(&self.file, off, &mut buf)?;
        buf[COW_PAGE_HDR] ^= 0xff;
        cow_write_at(&self.file, off, &buf)
    }

    #[cfg(test)]
    pub(super) fn live_record_count(&self) -> usize {
        self.header.live_paths as usize
    }

    #[cfg(test)]
    pub(super) fn live_xattr_bytes(&self) -> u64 {
        self.header.xattr_bytes
    }

    pub(super) fn has_redirects(&self) -> bool {
        self.header.flags & META_HDR_FLAG_REDIRECTS != 0
    }

    #[cfg(test)]
    pub(super) fn io_stats(&self) -> (u64, u64, u64, u64, u64, u64, u64, u64) {
        (
            self.stats.cache_hits.load(Ordering::Relaxed),
            self.stats.raw_cache_hits.load(Ordering::Relaxed),
            self.stats.remote_reads.load(Ordering::Relaxed),
            self.stats.remote_read_bytes.load(Ordering::Relaxed),
            self.stats.remote_write_calls.load(Ordering::Relaxed),
            self.stats.remote_write_bytes.load(Ordering::Relaxed),
            self.stats.commits.load(Ordering::Relaxed),
            self.stats.committed_pages.load(Ordering::Relaxed),
        )
    }

    pub(super) fn sync_meta(&mut self) -> io::Result<()> {
        if self.tx.is_some() {
            return Err(invalid_meta("COW metadata sync inside transaction"));
        }
        let result = (|| -> io::Result<()> {
            self.commit_pending(true)?;
            if self.inflight.is_some() {
                return Ok(());
            }
            self.ensure_bitmap()?;
            let allocated = match self.bitmap.as_ref() {
                Some(bm) => {
                    let mut n = 0usize;
                    for i in 0..self.header.next_page as usize {
                        if i / 8 < bm.len() && bm[i / 8] & (1 << (i % 8)) != 0 {
                            n += 1;
                        }
                    }
                    n
                }
                None => 0,
            };
            let threshold = allocated.saturating_mul(2).saturating_add(1024);
            if self.header.next_page as usize > threshold {
                self.compact()?;
            }
            Ok(())
        })();
        if let Err(e) = &result {
            self.record_sync_error(e);
        }
        result
    }


    pub(super) fn meta_stat(&self) -> io::Result<std::fs::Metadata> {
        self.file.metadata()
    }

    pub(super) fn check_health(&self) -> io::Result<()> {
        self.check_commit_health()
    }

    pub(super) fn has_pending_work(&self) -> bool {
        self.publication_pending
            || self.has_pending()
            || self.bitmap_dirty
            || self.inflight.is_some()
            || self.durable_seq < self.write_seq
    }

    pub(super) fn record_sync_error(&mut self, e: &io::Error) {
        if self.commit_error.is_none() {
            error!("overlay metadata sync failed: {e}");
            self.commit_error = Some(e.raw_os_error().unwrap_or(libc::EIO));
        }
    }

    // The host may publish a wider mode before the worker commits guest
    // permissions. Link the existing inode once per dirty interval. Like the
    // upper's whiteouts, this relies on ordered namespace recovery: a later
    // publication must not survive a crash without the preceding link.
    pub(super) fn guard_publication(&mut self) -> io::Result<bool> {
        if self.publication_pending || self.write_seq == self.durable_seq {
            return Ok(false);
        }
        link_at(&self.upper, META_NAME, &self.upper, META_PENDING_NAME)?;
        self.publication_pending = true;
        Ok(true)
    }

    // A failed rollback can also affect a whiteout or a merged parent
    // without a metadata edit. Block reuse even in that case.
    pub(super) fn publication_failed(&mut self, e: &io::Error) -> io::Result<()> {
        self.record_sync_error(e);
        if !self.publication_pending {
            if let Err(err) = link_at(&self.upper, META_NAME, &self.upper, META_PENDING_NAME) {
                // Even a missing metadata inode must not make the next open
                // accept a partially modified upper as a fresh volume.
                error!("failed to link overlay guard after {e}: {err}");
                open_in_root(
                    &self.upper,
                    META_PENDING_NAME,
                    libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
                    Some(0o600),
                )?;
            }
            self.publication_pending = true;
        }
        Ok(())
    }

    // A sync can finish after a later mutation. Only the owner of the
    // marker can remove it, and only once all published changes are durable.
    fn clear_guard_if_durable(&mut self) -> io::Result<()> {
        self.check_commit_health()?;
        if !self.publication_pending || self.durable_seq < self.write_seq {
            return Ok(());
        }
        self.remove_publication_guard()
    }

    pub(super) fn remove_publication_guard(&mut self) -> io::Result<()> {
        debug_assert!(self.publication_pending);
        // Losing this unlink on crash can only cause a conservative refusal.
        let result = unlink_at(&self.upper, META_PENDING_NAME, 0);
        if let Err(e) = &result {
            self.record_sync_error(e);
        } else {
            self.publication_pending = false;
        }
        result
    }

    pub(super) fn sync_target(&self) -> u64 {
        self.write_seq
    }

    pub(super) fn prepare_sync(&mut self, target: u64) -> io::Result<CowSyncStep> {
        let result = self.prepare_sync_inner(target);
        if let Err(e) = &result {
            self.record_sync_error(e);
        }
        result
    }

    fn prepare_sync_inner(&mut self, target: u64) -> io::Result<CowSyncStep> {
        if self.tx.is_some() {
            return Err(invalid_meta("COW metadata sync inside transaction"));
        }
        self.poll_done()?;
        self.drain_pending_free(usize::MAX)?;
        self.check_commit_health()?;
        if self.durable_seq >= target {
            self.clear_guard_if_durable()?;
            return Ok(CowSyncStep::Done);
        }
        if self.inflight.is_none() {
            if !self.has_pending() && self.committed_seq < target {
                return Err(invalid_meta("COW metadata target was not committed"));
            }
            self.enqueue_job(true)?;
        }
        let seq = self
            .inflight
            .ok_or_else(|| invalid_meta("COW metadata commit was not queued"))?;
        let completion = self
            .worker
            .as_ref()
            .ok_or_else(|| invalid_meta("COW metadata commit worker missing"))?
            .completion
            .clone();
        Ok(CowSyncStep::Wait { completion, seq })
    }

    #[cfg(test)]
    pub(super) fn flush_async_for_test(&mut self) -> io::Result<()> {
        self.enqueue_job(false)?;
        self.wait_inflight()
    }

    #[cfg(test)]
    pub(super) fn break_directory_sync_for_test(&mut self) {
        // renameat still works on O_PATH, but the following fsync must fail.
        self.upper =
            open_in_root(&self.upper, b"", libc::O_PATH | libc::O_DIRECTORY, None).unwrap();
    }

    #[cfg(test)]
    pub(super) fn inject_commit_error_for_test(&mut self, errno: i32) {
        self.commit_error = Some(errno);
    }

    #[cfg(test)]
    pub(super) fn set_usage_for_test(&mut self, paths: u32, meta_bytes: u64, xattr_bytes: u64) {
        self.header.live_paths = paths;
        self.header.meta_bytes = meta_bytes;
        self.header.xattr_bytes = xattr_bytes;
    }

    #[cfg(test)]
    pub(super) fn usage_for_test(&self) -> (u32, u64, u64) {
        (
            self.header.live_paths,
            self.header.meta_bytes,
            self.header.xattr_bytes,
        )
    }

    pub(super) fn begin_tx(&mut self) -> io::Result<()> {
        if self.tx.is_some() {
            return Err(invalid_meta("nested COW metadata transaction"));
        }
        self.poll_done()?;
        self.check_commit_health()?;
        self.tx = Some(CowTxUndo {
            header: self.header.clone(),
            bitmap_was_none: self.bitmap.is_none(),
            bitmap_dirty: self.bitmap_dirty,
            next_free_hint: self.next_free_hint,
            bitmap_bits: CowMap::default(),
            new_pages: CowMap::default(),
            dirty_old: CowMap::default(),
            pending_blob_old: CowMap::default(),
            retired_len: self.retired.len(),
            uncommitted_free: None,
            shared_refs_touched: false,
            shared_refs_loaded: self.shared_refs_loaded,
            header_dirty: self.header_dirty,
            ops_since_flush: self.ops_since_flush,
            commit_error: self.commit_error,
            write_seq: self.write_seq,
            inplace_undo: Vec::new(),
        });
        Ok(())
    }

    pub(super) fn commit_tx(&mut self) -> io::Result<()> {
        let Some(tx) = self.tx.take() else {
            return Err(invalid_meta("COW metadata transaction missing"));
        };
        match self.maybe_flush() {
            Ok(()) => Ok(()),
            Err(e) => {
                let errno = e.raw_os_error().unwrap_or(libc::EIO);
                self.restore_tx_undo(tx);
                if self.commit_error.is_none() {
                    error!("overlay metadata commit failed: {e}");
                    self.commit_error = Some(errno);
                }
                Err(e)
            }
        }
    }

    pub(super) fn rollback_tx(&mut self) {
        if let Some(tx) = self.tx.take() {
            self.restore_tx_undo(tx);
        }
    }

    fn restore_tx_undo(&mut self, tx: CowTxUndo) {
        self.header = tx.header;
        for (id, old) in tx.dirty_old {
            let mut dirty = self.dirty.borrow_mut();
            match old {
                Some(page) => {
                    dirty.insert(id, page);
                }
                None => {
                    dirty.remove(&id);
                }
            }
        }
        for (id, key, old_value) in tx.inplace_undo.into_iter().rev() {
            let mut dirty = self.dirty.borrow_mut();
            if let Some(page_arc) = dirty.get_mut(&id) {
                if let CowPage::Leaf { entries, .. } = Arc::make_mut(page_arc) {
                    if let Ok(i) =
                        entries.binary_search_by(|(k, _)| k.as_slice().cmp(key.as_slice()))
                    {
                        entries[i].1 = old_value;
                    }
                }
            }
        }
        for (id, old) in tx.pending_blob_old {
            match old {
                Some(raw) => {
                    self.pending_blob_raw.insert(id, raw);
                }
                None => {
                    self.pending_blob_raw.remove(&id);
                }
            }
        }
        for (id, old) in tx.new_pages {
            if old {
                self.new_pages.insert(id);
            } else {
                self.new_pages.remove(&id);
            }
        }
        if tx.bitmap_was_none {
            self.bitmap = None;
        } else if let Some(bm) = self.bitmap.as_mut() {
            for (id, old) in tx.bitmap_bits {
                let idx = id as usize;
                if idx / 8 >= bm.len() {
                    continue;
                }
                if old {
                    bm[idx / 8] |= 1 << (idx % 8);
                } else {
                    bm[idx / 8] &= !(1 << (idx % 8));
                }
            }
        }
        self.bitmap_dirty = tx.bitmap_dirty;
        self.next_free_hint = tx.next_free_hint;
        if self.retired.len() > tx.retired_len {
            for id in self.retired.drain(tx.retired_len..) {
                self.retired_set.remove(&id);
            }
        }
        if let Some(free) = tx.uncommitted_free {
            self.uncommitted_free = free;
        }
        if tx.shared_refs_touched {
            self.shared_refs.clear();
            self.shared_refs_loaded = false;
        } else {
            self.shared_refs_loaded = tx.shared_refs_loaded;
        }
        self.header_dirty = tx.header_dirty;
        self.ops_since_flush = tx.ops_since_flush;
        self.commit_error = tx.commit_error;
        self.write_seq = tx.write_seq;
        self.cache = RefCell::new(CowCache::new());
        self.raw_cache = RefCell::new(CowRawCache::new());
        self.path_cache = RefCell::new(CowPathCache::new());
        self.blob_cache = RefCell::new(CowBlobCache::new());
    }

    fn with_internal_tx<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> io::Result<T>,
    ) -> io::Result<T> {
        if self.tx.is_some() {
            return f(self);
        }
        self.begin_tx()?;
        match f(self) {
            Ok(value) => {
                self.commit_tx()?;
                Ok(value)
            }
            Err(e) => {
                self.rollback_tx();
                Err(e)
            }
        }
    }

    fn tx_log_dirty(&mut self, id: u32) {
        if self.tx.is_none() {
            return;
        }
        let old = self.dirty.borrow().get(&id).cloned();
        self.tx
            .as_mut()
            .unwrap()
            .dirty_old
            .entry(id)
            .or_insert(old);
    }

    fn tx_log_pending_blob(&mut self, id: u32) {
        if self.tx.is_none() {
            return;
        }
        let old = self.pending_blob_raw.get(&id).cloned();
        self.tx
            .as_mut()
            .unwrap()
            .pending_blob_old
            .entry(id)
            .or_insert(old);
    }

    fn tx_log_new_page(&mut self, id: u32) {
        if self.tx.is_none() {
            return;
        }
        let old = self.new_pages.contains(&id);
        self.tx
            .as_mut()
            .unwrap()
            .new_pages
            .entry(id)
            .or_insert(old);
    }

    fn tx_log_bitmap_bit(&mut self, id: u32) {
        if self.tx.is_none() {
            return;
        }
        let was_none = self.tx.as_ref().unwrap().bitmap_was_none;
        if was_none {
            return;
        }
        let old = self
            .bitmap
            .as_ref()
            .map_or(false, |bm| match bm.get(id as usize / 8) {
                Some(byte) => byte & (1 << (id as usize % 8)) != 0,
                None => false,
            });
        self.tx
            .as_mut()
            .unwrap()
            .bitmap_bits
            .entry(id)
            .or_insert(old);
    }

    fn tx_touch_uncommitted_free(&mut self) {
        if self.tx.is_some() && self.tx.as_ref().unwrap().uncommitted_free.is_none() {
            let copy = self.uncommitted_free.clone();
            self.tx.as_mut().unwrap().uncommitted_free = Some(copy);
        }
    }

    fn tx_mark_shared_refs(&mut self) {
        if let Some(tx) = self.tx.as_mut() {
            tx.shared_refs_touched = true;
        }
    }

    fn pending_blob_insert(&mut self, id: u32, raw: Arc<Vec<u8>>) {
        self.tx_log_pending_blob(id);
        self.pending_blob_raw.insert(id, raw);
    }

    fn pending_blob_remove(&mut self, id: u32) {
        self.tx_log_pending_blob(id);
        self.pending_blob_raw.remove(&id);
    }

    fn new_pages_insert(&mut self, id: u32) {
        self.tx_log_new_page(id);
        self.new_pages.insert(id);
    }

    fn new_pages_remove(&mut self, id: u32) {
        self.tx_log_new_page(id);
        self.new_pages.remove(&id);
    }

    fn bitmap_set_bit(&mut self, id: usize) {
        self.tx_log_bitmap_bit(id as u32);
        self.bitmap.as_mut().unwrap()[id / 8] |= 1 << (id % 8);
    }

    fn bitmap_clear_bit(&mut self, id: usize) {
        self.tx_log_bitmap_bit(id as u32);
        self.bitmap.as_mut().unwrap()[id / 8] &= !(1 << (id % 8));
    }

    fn dirty_insert(&mut self, id: u32, page: Arc<CowPage>) {
        self.tx_log_dirty(id);
        self.dirty.borrow_mut().insert(id, page);
    }

    fn dirty_remove(&mut self, id: u32) {
        self.tx_log_dirty(id);
        self.dirty.borrow_mut().remove(&id);
    }

    fn persist_header(&mut self) -> io::Result<()> {
        self.header_dirty = true;
        self.ops_since_flush = self.ops_since_flush.saturating_add(1);
        self.write_seq = self.write_seq.saturating_add(1);
        if self.tx.is_some() {
            return Ok(());
        }
        self.maybe_flush()
    }

    fn check_commit_health(&self) -> io::Result<()> {
        if let Some(errno) = self.commit_error {
            return Err(io::Error::from_raw_os_error(errno));
        }
        match self.read_error.get() {
            1 => return Err(invalid_meta("COW metadata read validation failed")),
            2 => return Err(io::Error::from_raw_os_error(libc::EIO)),
            _ => {}
        }
        Ok(())
    }

    fn record_read_error(&self, e: &io::Error) {
        if self.read_error.get() == 0 {
            self.read_error.set(if e.kind() == std::io::ErrorKind::InvalidData {
                1
            } else {
                2
            });
            error!("overlay metadata read failed: {e}");
        }
    }

    fn has_pending(&self) -> bool {
        !self.dirty.borrow().is_empty()
            || !self.pending_blob_raw.is_empty()
            || self.header_dirty
            || !self.retired.is_empty()
    }

    fn process_done(&mut self, done: CommitDone) -> io::Result<()> {
        self.inflight = None;
        let covered = self.inflight_covered;
        let was_sync = self.inflight_sync;
        self.inflight_covered = 0;
        self.inflight_sync = false;
        if let Err(e) = done.result {
            let errno = e.raw_os_error().unwrap_or(libc::EIO);
            if self.commit_error.is_none() {
                error!("overlay metadata commit failed: {e}");
            }
            self.commit_error = Some(errno);
            self.inflight_pages.clear();
            self.inflight_blob_raw.clear();
            self.inflight_ids.clear();
            self.inflight_free.clear();
            self.cache = RefCell::new(CowCache::new());
            self.raw_cache = RefCell::new(CowRawCache::new());
            self.path_cache = RefCell::new(CowPathCache::new());
            self.blob_cache = RefCell::new(CowBlobCache::new());
            return Err(e);
        }
        self.committed_seq = self.committed_seq.max(covered);
        if was_sync {
            self.durable_seq = self.durable_seq.max(covered);
        }
        for (id, raw) in done.raw_pages {
            self.raw_cache.borrow_mut().insert(id, raw);
        }
        let free = std::mem::take(&mut self.inflight_free);
        self.pending_free.extend(free);
        for (id, raw) in self.inflight_blob_raw.drain() {
            self.raw_cache.borrow_mut().insert(id, raw);
        }
        let ids: Vec<u32> = self.inflight_ids.drain().collect();
        let mut to_drop: Vec<Arc<CowPage>> = Vec::new();
        for id in ids {
            if let Some(page) = self.inflight_pages.remove(&id) {
                to_drop.push(page);
            }
        }
        self.send_to_reclaimer(to_drop);
        Ok(())
    }

    fn send_to_reclaimer(&mut self, pages: Vec<Arc<CowPage>>) {
        if pages.is_empty() {
            return;
        }
        if self.reclaimer.is_none() {
            match ReclaimWorker::spawn() {
                Ok(worker) => self.reclaimer = Some(worker),
                Err(_) => {
                    drop(pages);
                    return;
                }
            }
        }
        if let Some(tx) = self.reclaimer.as_ref().and_then(|r| r.tx.as_ref()) {
            let _ = tx.send(pages);
        } else {
            drop(pages);
        }
    }

    fn drain_pending_free(&mut self, limit: usize) -> io::Result<()> {
        if self.pending_free.is_empty() || limit == 0 {
            return Ok(());
        }
        let n = limit.min(self.pending_free.len());
        let ids: Vec<u32> = self.pending_free.drain(..n).collect();
        let mut to_drop: Vec<Arc<CowPage>> = Vec::new();
        for id in ids {
            let idx = id as usize;
            if idx < COW_BITMAP_MAX_PAGES && self.bitmap.is_some() {
                self.bitmap_clear_bit(idx);
            }
            self.dirty_remove(id);
            self.pending_blob_remove(id);
            self.new_pages_remove(id);
            if let Some(page) = self.cache.borrow_mut().remove(id) {
                to_drop.push(page);
            }
            self.raw_cache.borrow_mut().remove(id);
        }
        self.send_to_reclaimer(to_drop);
        Ok(())
    }

    fn poll_done(&mut self) -> io::Result<()> {
        if self.inflight.is_none() {
            return Ok(());
        }
        let Some(worker) = self.worker.as_ref() else {
            return Err(invalid_meta("COW metadata commit worker missing"));
        };
        if let Some(done) = worker.completion.take_done() {
            self.process_done(done)?;
        }
        Ok(())
    }

    fn wait_inflight(&mut self) -> io::Result<()> {
        self.poll_done()?;
        if let Some(seq) = self.inflight {
            let completion = self
                .worker
                .as_ref()
                .ok_or_else(|| invalid_meta("COW metadata commit worker missing"))?
                .completion
                .clone();
            completion.wait_seq(seq);
            self.poll_done()?;
            if self.inflight.is_some() {
                return Err(invalid_meta("COW metadata commit completion missing"));
            }
        }
        Ok(())
    }

    fn write_offset(&self, id: u32) -> io::Result<u64> {
        if id >= COW_BITMAP_MAX_PAGES as u32 {
            return Err(invalid_meta("COW page id exceeds allocation cap"));
        }
        COW_DATA_START
            .checked_add(id as u64 * COW_PAGE_SIZE as u64)
            .ok_or_else(|| invalid_meta("COW page offset overflow"))
    }

    fn enqueue_job(&mut self, sync: bool) -> io::Result<()> {
        if self.tx.is_some() {
            return Err(invalid_meta("COW metadata commit inside transaction"));
        }
        self.check_commit_health()?;
        if self.inflight.is_some() {
            return Err(invalid_meta("COW commit already in flight"));
        }
        self.drain_pending_free(usize::MAX)?;
        self.ensure_bitmap()?;
        // A background commit and its later fdatasync share a generation,
        // but each needs a distinct completion for concurrent fsync/revoke.
        self.job_seq = self
            .job_seq
            .checked_add(1)
            .ok_or_else(|| invalid_meta("COW commit sequence overflow"))?;
        if !self.has_pending() {
            if sync && self.committed_seq > self.durable_seq {
                let tx = self
                    .worker
                    .as_ref()
                    .and_then(|w| w.tx.as_ref())
                    .ok_or_else(|| invalid_meta("COW commit worker stopped"))?;
                tx.send(CommitJob {
                    seq: self.job_seq,
                    sync: true,
                    #[cfg(test)]
                    fail_stage: self.fail_commit_stage,
                    ..Default::default()
                })
                .map_err(|_| invalid_meta("COW commit worker stopped"))?;
                self.inflight = Some(self.job_seq);
                self.inflight_covered = self.committed_seq;
                self.inflight_sync = true;
            }
            return Ok(());
        }
        let prev_header = self.header.clone();
        let prev_header_copy = self.header_copy;
        let prev_header_dirty = self.header_dirty;
        let prev_ops_since_flush = self.ops_since_flush;
        let prev_bitmap_dirty = self.bitmap_dirty;
        let prev_new_pages = self.new_pages.clone();
        let mut inflight_ids = CowSet::with_capacity_and_hasher(
            self.dirty.borrow().len() + self.pending_blob_raw.len(),
            Default::default(),
        );
        let mut commit_bitmap = self.bitmap.as_ref().unwrap().clone();
        {
            let dirty = self.dirty.borrow();
            for id in dirty.keys() {
                if *id >= self.header.next_page
                    || *id as usize >= COW_BITMAP_MAX_PAGES
                    || commit_bitmap[*id as usize / 8] & (1 << (*id as usize % 8)) == 0
                    || !inflight_ids.insert(*id)
                {
                    return Err(invalid_meta("COW dirty page is not allocated"));
                }
            }
        }
        for id in self.pending_blob_raw.keys() {
            if *id >= self.header.next_page
                || *id as usize >= COW_BITMAP_MAX_PAGES
                || commit_bitmap[*id as usize / 8] & (1 << (*id as usize % 8)) == 0
                || !inflight_ids.insert(*id)
            {
                return Err(invalid_meta("COW blob page is not allocated"));
            }
        }
        for id in &self.retired {
            if *id >= self.header.next_page
                || *id as usize >= COW_BITMAP_MAX_PAGES
                || inflight_ids.contains(id)
            {
                return Err(invalid_meta("COW retired page is live or out of range"));
            }
            let idx = *id as usize;
            if commit_bitmap[idx / 8] & (1 << (idx % 8)) == 0 {
                return Err(invalid_meta("COW retired page is not allocated"));
            }
            commit_bitmap[idx / 8] &= !(1 << (idx % 8));
        }
        for root in [self.header.root_meta, self.header.root_xattr] {
            if root != COW_ROOT_NONE
                && (root >= self.header.next_page
                    || commit_bitmap[root as usize / 8] & (1 << (root as usize % 8)) == 0)
            {
                return Err(invalid_meta("COW header root is not allocated"));
            }
        }
        let gen = self
            .header
            .generation
            .checked_add(1)
            .ok_or_else(|| invalid_meta("COW metadata generation overflow"))?;
        let toggle = if self.header.bitmap_copy == 0 { 1 } else { 0 };
        let bitmap_crc = cow_crc32(&commit_bitmap);
        let mut snapshot = self.header.clone();
        snapshot.generation = gen;
        snapshot.bitmap_copy = toggle;
        snapshot.bitmap_crc = bitmap_crc;
        let raw_hdr = encode_cow_header(&snapshot);
        let (header_off, header_block, next_header_copy) = match self.header_copy {
            None => {
                // The first commit initializes both required slots.
                let mut block = vec![0u8; COW_HDR_B_OFF as usize + COW_HDR_LEN];
                block[..COW_HDR_LEN].copy_from_slice(&raw_hdr);
                block[COW_HDR_B_OFF as usize..COW_HDR_B_OFF as usize + COW_HDR_LEN]
                    .copy_from_slice(&raw_hdr);
                (COW_HDR_A_OFF, block, Some(0u8))
            }
            Some(active) => {
                let next = if active == 0 { 1u8 } else { 0u8 };
                let off = if next == 0 { COW_HDR_A_OFF } else { COW_HDR_B_OFF };
                (off, raw_hdr.to_vec(), Some(next))
            }
        };
        let bitmap_off = if toggle == 0 {
            COW_BITMAP_A_OFF
        } else {
            COW_BITMAP_B_OFF
        };
        if self.worker.is_none() {
            self.worker = Some(CommitWorker::spawn(self.file.try_clone()?, self.stats.clone())?);
        }
        let dirty = std::mem::take(&mut *self.dirty.borrow_mut());
        let pending_blob = std::mem::take(&mut self.pending_blob_raw);
        let retired = std::mem::take(&mut self.retired);
        self.retired_set.clear();
        let mut tree_pages = Vec::with_capacity(dirty.len());
        for (id, page) in dirty {
            tree_pages.push((id, page));
            self.new_pages.remove(&id);
        }
        let mut blob_pages = Vec::with_capacity(pending_blob.len());
        for (id, raw) in pending_blob {
            blob_pages.push((id, raw));
            self.new_pages.remove(&id);
        }
        self.header.generation = gen;
        self.header.bitmap_copy = toggle;
        self.header.bitmap_crc = bitmap_crc;
        self.header_copy = next_header_copy;
        self.header_dirty = false;
        self.ops_since_flush = 0;
        self.bitmap_dirty = false;
        self.inflight_ids = inflight_ids;
        for (id, page) in &tree_pages {
            self.inflight_pages.insert(*id, page.clone());
        }
        for (id, raw) in &blob_pages {
            self.inflight_blob_raw.insert(*id, raw.clone());
        }
        self.inflight_free = retired;
        self.inflight_covered = self.write_seq;
        self.inflight_sync = sync;
        self.inflight = Some(self.job_seq);
        let job = CommitJob {
            seq: self.job_seq,
            tree_pages,
            blob_pages,
            bitmap: commit_bitmap,
            bitmap_off,
            header_off,
            header_block,
            sync,
            #[cfg(test)]
            io_delay_us: cow_test_io_delay_us(),
            #[cfg(test)]
            fail_stage: self.fail_commit_stage,
        };
        let tx = self
            .worker
            .as_ref()
            .and_then(|w| w.tx.as_ref())
            .ok_or_else(|| invalid_meta("COW commit worker stopped"))?;
        if let Err(mpsc::SendError(job)) = tx.send(job) {
            let CommitJob {
                tree_pages,
                blob_pages,
                ..
            } = job;
            self.header = prev_header;
            self.header_copy = prev_header_copy;
            self.header_dirty = prev_header_dirty;
            self.ops_since_flush = prev_ops_since_flush;
            self.bitmap_dirty = prev_bitmap_dirty;
            self.new_pages = prev_new_pages;
            {
                let mut dirty = self.dirty.borrow_mut();
                for (id, page) in tree_pages {
                    dirty.insert(id, page);
                }
            }
            self.pending_blob_raw = blob_pages.into_iter().collect();
            self.retired = self.inflight_free.clone();
            self.retired_set = self.retired.iter().copied().collect();
            self.inflight_ids.clear();
            self.inflight_pages.clear();
            self.inflight_blob_raw.clear();
            self.inflight_free.clear();
            self.inflight_covered = 0;
            self.inflight_sync = false;
            self.inflight = None;
            error!("overlay metadata commit queue failed: worker stopped");
            self.commit_error = Some(libc::EIO);
            return Err(invalid_meta("COW commit worker stopped"));
        }
        Ok(())
    }

    fn commit_pending(&mut self, sync: bool) -> io::Result<()> {
        self.check_commit_health()?;
        self.poll_done()?;
        self.drain_pending_free(usize::MAX)?;
        if self.has_pending() {
            if self.inflight.is_some() {
                self.wait_inflight()?;
            }
            self.enqueue_job(sync)?;
            if sync {
                self.wait_inflight()?;
            }
        } else if sync {
            if self.inflight.is_some() {
                self.wait_inflight()?;
            }
            self.file.sync_data()?;
            self.durable_seq = self.durable_seq.max(self.committed_seq.min(self.write_seq));
        }
        if sync {
            self.clear_guard_if_durable()?;
        }
        Ok(())
    }

    fn ensure_bitmap(&mut self) -> io::Result<()> {
        if self.bitmap.is_some() {
            return Ok(());
        }
        let buf = if self.header.next_page == 0 && self.header.bitmap_crc == 0 {
            vec![0u8; COW_BITMAP_BYTES]
        } else {
            let off = if self.header.bitmap_copy == 0 {
                COW_BITMAP_A_OFF
            } else {
                COW_BITMAP_B_OFF
            };
            let mut buf = vec![0u8; COW_BITMAP_BYTES];
            cow_read_at(&self.file, off, &mut buf)?;
            if cow_crc32(&buf) != self.header.bitmap_crc {
                return Err(invalid_meta("COW allocation bitmap CRC mismatch"));
            }
            for i in self.header.next_page as usize..COW_BITMAP_MAX_PAGES {
                if buf[i / 8] & (1 << (i % 8)) != 0 {
                    return Err(invalid_meta("COW bitmap marks an unused page"));
                }
            }
            for root in [self.header.root_meta, self.header.root_xattr] {
                if root != COW_ROOT_NONE
                    && (root >= self.header.next_page
                        || buf[root as usize / 8] & (1 << (root as usize % 8)) == 0)
                {
                    return Err(invalid_meta("COW bitmap frees a live root page"));
                }
            }
            buf
        };
        self.bitmap = Some(buf);
        Ok(())
    }

    fn alloc_page(&mut self) -> io::Result<u32> {
        self.ensure_bitmap()?;
        if self.tx.is_some() && !self.uncommitted_free.is_empty() {
            self.tx_touch_uncommitted_free();
        }
        while let Some(id) = self.uncommitted_free.pop() {
            if id as usize >= COW_BITMAP_MAX_PAGES {
                continue;
            }
            let idx = id as usize;
            let free = self.bitmap.as_ref().unwrap()[idx / 8] & (1 << (idx % 8)) == 0;
            if free {
                self.bitmap_set_bit(idx);
                if id >= self.header.next_page {
                    self.header.next_page = id + 1;
                }
                self.new_pages_insert(id);
                self.bitmap_dirty = true;
                return Ok(id);
            }
        }
        let total = COW_BITMAP_MAX_PAGES;
        let start = self.next_free_hint.min(COW_BITMAP_MAX_PAGES);
        let mut chosen = None;
        for id in start..total {
            if self.bitmap.as_ref().unwrap()[id / 8] & (1 << (id % 8)) == 0 {
                chosen = Some(id);
                break;
            }
        }
        if chosen.is_none() {
            for id in 0..start {
                if self.bitmap.as_ref().unwrap()[id / 8] & (1 << (id % 8)) == 0 {
                    chosen = Some(id);
                    break;
                }
            }
        }
        let Some(id) = chosen else {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        };
        self.bitmap_set_bit(id);
        if (id as u32) >= self.header.next_page {
            self.header.next_page = id as u32 + 1;
        }
        self.next_free_hint = id + 1;
        self.bitmap_dirty = true;
        self.new_pages_insert(id as u32);
        Ok(id as u32)
    }

    fn alloc_contiguous(&mut self, count: usize) -> io::Result<Option<u32>> {
        self.ensure_bitmap()?;
        let total = COW_BITMAP_MAX_PAGES;
        if count == 0 || count > total {
            return Ok(None);
        }
        // Reuse a contiguous run at the top of the uncommitted-free stack
        // (common for replaced blob extents) before extending the file.
        if self.uncommitted_free.len() >= count {
            let n = self.uncommitted_free.len();
            let tail = &self.uncommitted_free[n - count..];
            let mut contiguous = true;
            for i in 1..count {
                if tail[i] != tail[i - 1].saturating_add(1) || tail[i] >= total as u32 {
                    contiguous = false;
                    break;
                }
            }
            if contiguous && tail[0] as usize + count <= total {
                let first = tail[0];
                let mut free_ok = true;
                for i in 0..count {
                    let id = first as usize + i;
                    if self.bitmap.as_ref().unwrap()[id / 8] & (1 << (id % 8)) != 0 {
                        free_ok = false;
                        break;
                    }
                }
                if free_ok {
                    self.tx_touch_uncommitted_free();
                    self.uncommitted_free.truncate(n - count);
                    for i in 0..count {
                        let id = first as usize + i;
                        self.bitmap_set_bit(id);
                        self.new_pages_insert(id as u32);
                    }
                    if first + count as u32 > self.header.next_page {
                        self.header.next_page = first + count as u32;
                    }
                    self.bitmap_dirty = true;
                    return Ok(Some(first));
                }
            }
        }
        let start = self.next_free_hint.min(total);
        let bm = self.bitmap.as_ref().unwrap();
        let mut found: Option<u32> = None;
        let mut run = 0usize;
        let mut run_start = 0usize;
        'outer: {
            for id in start..total {
                if bm[id / 8] & (1 << (id % 8)) == 0 {
                    if run == 0 {
                        run_start = id;
                    }
                    run += 1;
                    if run == count {
                        found = Some(run_start as u32);
                        break 'outer;
                    }
                } else {
                    run = 0;
                }
            }
            for id in 0..start {
                if bm[id / 8] & (1 << (id % 8)) == 0 {
                    if run == 0 {
                        run_start = id;
                    }
                    run += 1;
                    if run == count {
                        found = Some(run_start as u32);
                        break 'outer;
                    }
                } else {
                    run = 0;
                }
            }
        }
        let Some(first) = found else {
            return Ok(None);
        };
        for id in first..first + count as u32 {
            self.bitmap_set_bit(id as usize);
            self.new_pages_insert(id);
        }
        if first + count as u32 > self.header.next_page {
            self.header.next_page = first + count as u32;
        }
        self.next_free_hint = (first as usize + count).min(total);
        self.bitmap_dirty = true;
        Ok(Some(first))
    }

    fn clear_bitmap_bit(&mut self, id: u32) -> io::Result<()> {
        self.ensure_bitmap()?;
        let idx = id as usize;
        if idx >= self.header.next_page as usize
            || self.bitmap.as_ref().unwrap()[idx / 8] & (1 << (idx % 8)) == 0
        {
            return Err(invalid_meta("COW freeing an unallocated page"));
        }
        self.bitmap_clear_bit(idx);
        self.bitmap_dirty = true;
        Ok(())
    }

    fn retire_page(&mut self, id: u32) -> io::Result<()> {
        if id == COW_ROOT_NONE {
            return Ok(());
        }
        if self.new_pages.contains(&id) {
            self.new_pages_remove(id);
            self.dirty_remove(id);
            self.pending_blob_remove(id);
            self.clear_bitmap_bit(id)?;
            self.tx_touch_uncommitted_free();
            self.uncommitted_free.push(id);
            return Ok(());
        }
        if self.retired_set.insert(id) {
            self.retired.push(id);
        }
        Ok(())
    }

    fn ensure_shared_refs(&mut self) -> io::Result<()> {
        if self.shared_refs_loaded {
            return Ok(());
        }
        let mut entries = Vec::new();
        self.collect_range(CowTree::Xattr, None, None, &mut entries)?;
        let mut counts: CowMap<u32, u32> = CowMap::default();
        for (_, raw) in entries {
            if let CowXattrVal::Blob {
                first,
                shared: true,
                ..
            } = CowXattrVal::decode(&raw)?
            {
                let c = counts.entry(first).or_insert(0);
                *c = c.saturating_add(1);
            }
        }
        self.shared_refs = counts;
        self.shared_refs_loaded = true;
        self.tx_mark_shared_refs();
        Ok(())
    }

    fn retire_blob_chain(
        &mut self,
        first: u32,
        len: u32,
        contiguous: bool,
        shared: bool,
    ) -> io::Result<()> {
        if len == 0 || first == COW_ROOT_NONE {
            return Ok(());
        }
        if shared {
            self.ensure_shared_refs()?;
            self.tx_mark_shared_refs();
            let remaining = match self.shared_refs.get_mut(&first) {
                Some(count) if *count > 1 => {
                    *count -= 1;
                    *count
                }
                Some(count) if *count == 1 => {
                    self.shared_refs.remove(&first);
                    0
                }
                _ => return Err(invalid_meta("COW shared blob refcount underflow")),
            };
            if remaining > 0 {
                return Ok(());
            }
        }
        self.blob_cache.borrow_mut().remove(first);
        let count = (len as usize).div_ceil(COW_PAGE_PAYLOAD);
        if contiguous {
            if first as usize + count > self.header.next_page as usize
                || first as usize + count > COW_BITMAP_MAX_PAGES
            {
                return Err(invalid_meta("invalid COW contiguous blob extent"));
            }
            for i in 0..count {
                self.retire_page(first + i as u32)?;
            }
            return Ok(());
        }
        let mut page_id = first;
        let mut seen = CowSet::with_capacity_and_hasher(count, Default::default());
        for i in 0..count {
            if page_id == COW_ROOT_NONE
                || page_id >= self.header.next_page
                || !seen.insert(page_id)
            {
                return Err(invalid_meta("invalid COW blob chain"));
            }
            let raw = self.read_physical_raw(page_id)?;
            let (next, _) = decode_blob_page(&raw)?;
            self.retire_page(page_id)?;
            if i + 1 < count {
                if next == COW_ROOT_NONE {
                    return Err(invalid_meta("truncated COW blob chain"));
                }
                page_id = next;
            }
        }
        Ok(())
    }

    fn maybe_flush(&mut self) -> io::Result<()> {
        self.poll_done()?;
        self.check_commit_health()?;
        self.drain_pending_free(128)?;
        let dirty_bytes = (self.dirty.borrow().len() + self.pending_blob_raw.len())
            .saturating_mul(COW_PAGE_SIZE);
        if self.inflight.is_none() {
            if dirty_bytes >= COW_DIRTY_SOFT_BYTES || self.ops_since_flush >= COW_FLUSH_OPS {
                if self.has_pending() {
                    self.enqueue_job(false)?;
                }
            }
        } else if dirty_bytes >= COW_DIRTY_HARD_BYTES
            || self.ops_since_flush >= COW_FLUSH_OPS.saturating_mul(4)
        {
            // Hard backpressure only: the guest request waits for the
            // previous remote commit before dirty memory can exceed budget.
            self.wait_inflight()?;
            if self.has_pending() {
                self.enqueue_job(false)?;
            }
        }
        Ok(())
    }

    fn read_physical_raw(&self, id: u32) -> io::Result<Arc<Vec<u8>>> {
        self.check_commit_health()?;
        if let Some(raw) = self.inflight_blob_raw.get(&id) {
            return Ok(raw.clone());
        }
        if let Some(raw) = self.pending_blob_raw.get(&id) {
            return Ok(raw.clone());
        }
        if let Some(raw) = self.raw_cache.borrow().get(id) {
            CowIoStats::add(&self.stats.raw_cache_hits, 1);
            return Ok(raw);
        }
        let off = self.write_offset(id)?;
        let mut buf = vec![0u8; COW_PAGE_SIZE];
        cow_read_at(&self.file, off, &mut buf)?;
        CowIoStats::add(&self.stats.remote_reads, 1);
        CowIoStats::add(&self.stats.remote_read_bytes, COW_PAGE_SIZE as u64);
        let raw = Arc::new(buf);
        self.raw_cache.borrow_mut().insert(id, raw.clone());
        Ok(raw)
    }

    fn read_page(&self, id: u32) -> io::Result<Arc<CowPage>> {
        let result = self.read_page_inner(id);
        if let Err(e) = &result {
            self.record_read_error(e);
        }
        result
    }

    fn read_page_inner(&self, id: u32) -> io::Result<Arc<CowPage>> {
        self.check_commit_health()?;
        if let Some(p) = self.dirty.borrow().get(&id) {
            CowIoStats::add(&self.stats.cache_hits, 1);
            return Ok(p.clone());
        }
        if let Some(p) = self.inflight_pages.get(&id) {
            CowIoStats::add(&self.stats.cache_hits, 1);
            return Ok(p.clone());
        }
        if let Some(p) = self.cache.borrow().get(id) {
            CowIoStats::add(&self.stats.cache_hits, 1);
            return Ok(p);
        }
        if let Some(raw) = self.raw_cache.borrow().get(id) {
            CowIoStats::add(&self.stats.raw_cache_hits, 1);
            let page = Arc::new(decode_cow_page(&raw)?);
            self.cache.borrow_mut().insert(id, page.clone());
            return Ok(page);
        }
        let off = self.write_offset(id)?;
        let mut buf = vec![0u8; COW_PAGE_SIZE];
        cow_read_at(&self.file, off, &mut buf)?;
        CowIoStats::add(&self.stats.remote_reads, 1);
        CowIoStats::add(&self.stats.remote_read_bytes, COW_PAGE_SIZE as u64);
        let page = Arc::new(decode_cow_page(&buf)?);
        let raw = Arc::new(buf);
        self.raw_cache.borrow_mut().insert(id, raw);
        self.cache.borrow_mut().insert(id, page.clone());
        Ok(page)
    }

    fn store_dirty(&mut self, id: u32, page: CowPage) {
        self.dirty_insert(id, Arc::new(page));
    }

    fn find_leaf_id(&self, tree: CowTree, key: &[u8]) -> io::Result<Option<u32>> {
        let mut page_id = self.root_id(tree);
        if page_id == COW_ROOT_NONE {
            return Ok(None);
        }
        loop {
            let page = self.read_page(page_id)?;
            match &*page {
                CowPage::Leaf { tree: pt, .. } => {
                    if *pt != tree {
                        return Err(invalid_meta("COW tree kind mismatch"));
                    }
                    return Ok(Some(page_id));
                }
                CowPage::Internal { tree: pt, children } => {
                    if *pt != tree {
                        return Err(invalid_meta("COW tree kind mismatch"));
                    }
                    if children.is_empty() {
                        return Err(invalid_meta("empty COW internal node"));
                    }
                    let mut idx = children
                        .partition_point(|(k, _)| k.as_slice() <= key)
                        .saturating_sub(1);
                    if key < children[0].0.as_slice() {
                        idx = 0;
                    }
                    page_id = children[idx].1;
                }
            }
        }
    }

    fn update_existing_in_place(
        &mut self,
        tree: CowTree,
        key: &[u8],
        value: &[u8],
    ) -> io::Result<bool> {
        let Some(leaf_id) = self.find_leaf_id(tree, key)? else {
            return Ok(false);
        };
        if !self.new_pages.contains(&leaf_id) {
            return Ok(false);
        }
        let can_undo_entry = self
            .tx
            .as_ref()
            .map_or(false, |tx| !tx.dirty_old.contains_key(&leaf_id));
        if can_undo_entry {
            let undo_entry = {
                let mut dirty = self.dirty.borrow_mut();
                let Some(page_arc) = dirty.get_mut(&leaf_id) else {
                    return Ok(false);
                };
                match Arc::get_mut(page_arc) {
                    Some(CowPage::Leaf {
                        tree: pt,
                        entries,
                    }) => {
                        if *pt != tree {
                            return Err(invalid_meta("COW tree kind mismatch"));
                        }
                        let Ok(i) = entries.binary_search_by(|(k, _)| k.as_slice().cmp(key))
                        else {
                            return Ok(false);
                        };
                        if !cow_leaf_update_fits(entries, i, value.len())? {
                            return Ok(false);
                        }
                        let old_value = entries[i].1.clone();
                        entries[i].1.clear();
                        entries[i].1.extend_from_slice(value);
                        Some((leaf_id, key.to_vec(), old_value))
                    }
                    _ => None,
                }
            };
            if let Some(entry) = undo_entry {
                if let Some(tx) = self.tx.as_mut() {
                    tx.inplace_undo.push(entry);
                }
                return Ok(true);
            }
        }
        self.tx_log_dirty(leaf_id);
        let mut dirty = self.dirty.borrow_mut();
        let Some(page_arc) = dirty.get_mut(&leaf_id) else {
            return Ok(false);
        };
        let page = Arc::make_mut(page_arc);
        let CowPage::Leaf { tree: pt, entries } = page else {
            return Err(invalid_meta("COW leaf expected for in-place update"));
        };
        if *pt != tree {
            return Err(invalid_meta("COW tree kind mismatch"));
        }
        let Ok(i) = entries.binary_search_by(|(k, _)| k.as_slice().cmp(key)) else {
            return Ok(false);
        };
        if !cow_leaf_update_fits(entries, i, value.len())? {
            return Ok(false);
        }
        entries[i].1.clear();
        entries[i].1.extend_from_slice(value);
        Ok(true)
    }

    fn write_new_page(&mut self, page: CowPage) -> io::Result<u32> {
        if !cow_page_fits(&page)? {
            return Err(invalid_meta("COW page overflow"));
        }
        let id = self.alloc_page()?;
        self.store_dirty(id, page);
        Ok(id)
    }

    fn root_id(&self, tree: CowTree) -> u32 {
        match tree {
            CowTree::Meta => self.header.root_meta,
            CowTree::Xattr => self.header.root_xattr,
        }
    }

    fn set_root_id(&mut self, tree: CowTree, id: u32) {
        match tree {
            CowTree::Meta => self.header.root_meta = id,
            CowTree::Xattr => self.header.root_xattr = id,
        }
    }

    fn encode_meta_leaf_value(&mut self, key: &[u8], raw: &[u8]) -> io::Result<Vec<u8>> {
        if 4 + key.len() + 4 + raw.len() + COW_PAGE_HDR <= COW_PAGE_SIZE {
            return Ok(raw.to_vec());
        }
        let (first, len, crc, contiguous) = self.write_blob(raw)?;
        self.blob_cache
            .borrow_mut()
            .insert(first, len, crc, Arc::new(raw.to_vec()));
        let mut out = Vec::with_capacity(14);
        out.push(0xFF);
        out.extend_from_slice(&first.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.push(if contiguous { 1 } else { 0 });
        Ok(out)
    }

    fn decode_meta_leaf_value(&self, val: &[u8]) -> io::Result<Vec<u8>> {
        if val.len() == 14 && val[0] == 0xFF {
            let first = u32::from_le_bytes(val[1..5].try_into().unwrap());
            let len = u32::from_le_bytes(val[5..9].try_into().unwrap());
            let crc = u32::from_le_bytes(val[9..13].try_into().unwrap());
            let contiguous = match val[13] {
                0 => false,
                1 => true,
                _ => return Err(invalid_meta("invalid COW metadata overflow flag")),
            };
            if len as usize > MAX_META_RAW_BYTES {
                return Err(invalid_meta("COW metadata entry exceeds its cap"));
            }
            let data = self.read_blob_value(first, len, crc, contiguous)?;
            return Ok((*data).clone());
        }
        Ok(val.to_vec())
    }

    fn retire_meta_overflow(&mut self, val: &[u8]) -> io::Result<()> {
        if val.len() == 14 && val[0] == 0xFF {
            let first = u32::from_le_bytes(val[1..5].try_into().unwrap());
            let len = u32::from_le_bytes(val[5..9].try_into().unwrap());
            let contiguous = match val[13] {
                0 => false,
                1 => true,
                _ => return Err(invalid_meta("invalid COW metadata overflow flag")),
            };
            self.retire_blob_chain(first, len, contiguous, false)?;
        }
        Ok(())
    }

    fn lookup_raw(&self, tree: CowTree, key: &[u8]) -> io::Result<Option<Vec<u8>>> {
        let result = self.lookup_raw_inner(tree, key);
        if let Err(e) = &result {
            self.record_read_error(e);
        }
        result
    }

    fn lookup_raw_inner(&self, tree: CowTree, key: &[u8]) -> io::Result<Option<Vec<u8>>> {
        let mut page_id = self.root_id(tree);
        if page_id == COW_ROOT_NONE {
            return Ok(None);
        }
        loop {
            let page = self.read_page(page_id)?;
            match &*page {
                CowPage::Leaf { tree: pt, entries } => {
                    if *pt != tree {
                        return Err(invalid_meta("COW tree kind mismatch"));
                    }
                    let idx = entries.binary_search_by(|(k, _)| k.as_slice().cmp(key));
                    return Ok(idx.ok().map(|i| entries[i].1.clone()));
                }
                CowPage::Internal { tree: pt, children } => {
                    if *pt != tree {
                        return Err(invalid_meta("COW tree kind mismatch"));
                    }
                    if children.is_empty() {
                        return Err(invalid_meta("empty COW internal node"));
                    }
                    let mut idx = children
                        .partition_point(|(k, _)| k.as_slice() <= key)
                        .saturating_sub(1);
                    if key < children[0].0.as_slice() {
                        idx = 0;
                    }
                    page_id = children[idx].1;
                }
            }
        }
    }

    fn collect_range(
        &self,
        tree: CowTree,
        lower: Option<&[u8]>,
        upper: Option<&[u8]>,
        out: &mut Vec<(Vec<u8>, Vec<u8>)>,
    ) -> io::Result<()> {
        let root = self.root_id(tree);
        if root == COW_ROOT_NONE {
            return Ok(());
        }
        let result = self.collect_range_rec(root, tree, lower, upper, out);
        if let Err(e) = &result {
            self.record_read_error(e);
        }
        result
    }

    fn collect_range_rec(
        &self,
        page_id: u32,
        tree: CowTree,
        lower: Option<&[u8]>,
        upper: Option<&[u8]>,
        out: &mut Vec<(Vec<u8>, Vec<u8>)>,
    ) -> io::Result<()> {
        let page = self.read_page(page_id)?;
        match &*page {
            CowPage::Leaf { tree: pt, entries } => {
                if *pt != tree {
                    return Err(invalid_meta("COW tree kind mismatch"));
                }
                for (k, v) in entries {
                    if lower.map_or(false, |lo| k.as_slice() < lo) {
                        continue;
                    }
                    if upper.map_or(false, |hi| k.as_slice() >= hi) {
                        continue;
                    }
                    match tree {
                        CowTree::Meta => {
                            if !valid_meta_path(k) {
                                return Err(invalid_meta("invalid COW metadata path key"));
                            }
                        }
                        CowTree::Xattr => {
                            let Some(nul) = k.iter().position(|b| *b == 0) else {
                                return Err(invalid_meta("invalid COW xattr key"));
                            };
                            if !valid_meta_path(&k[..nul])
                                || !valid_meta_xattr_name(&k[nul + 1..])
                            {
                                return Err(invalid_meta("invalid COW xattr key"));
                            }
                        }
                    }
                    out.push((k.clone(), v.clone()));
                }
                Ok(())
            }
            CowPage::Internal { tree: pt, children } => {
                if *pt != tree {
                    return Err(invalid_meta("COW tree kind mismatch"));
                }
                for i in 0..children.len() {
                    let child_lo = children[i].0.as_slice();
                    let child_hi = children.get(i + 1).map(|(k, _)| k.as_slice());
                    if let Some(hi) = upper {
                        if child_lo >= hi {
                            break;
                        }
                    }
                    if let (Some(lo), Some(hi)) = (lower, child_hi) {
                        if lo >= hi {
                            continue;
                        }
                    }
                    if let Some(lo) = lower {
                        // A child's upper bound is the next separator; if its
                        // separator is below lower, skip it.
                        if child_hi.map_or(false, |hi| hi <= lo) {
                            continue;
                        }
                    }
                    self.collect_range_rec(children[i].1, tree, lower, upper, out)?;
                }
                Ok(())
            }
        }
    }

    fn insert_rec(
        &mut self,
        page_id: u32,
        tree: CowTree,
        key: &[u8],
        value: &[u8],
    ) -> io::Result<(u32, Option<(Vec<u8>, u32)>, Vec<u8>)> {
        let page = self.read_page(page_id)?;
        match &*page {
            CowPage::Leaf { tree: pt, entries } => {
                if *pt != tree {
                    return Err(invalid_meta("COW tree kind mismatch"));
                }
                let mut new_entries = entries.clone();
                let idx = new_entries
                    .binary_search_by(|(k, _)| k.as_slice().cmp(key));
                match idx {
                    Ok(i) => new_entries[i].1 = value.to_vec(),
                    Err(i) => new_entries.insert(i, (key.to_vec(), value.to_vec())),
                }
                if new_entries.is_empty() {
                    return Err(invalid_meta("empty leaf during insert"));
                }
                let first = new_entries[0].0.clone();
                let candidate = CowPage::Leaf {
                    tree,
                    entries: new_entries,
                };
                if cow_page_fits(&candidate)? {
                    let id = self.write_new_page(candidate)?;
                    self.retire_page(page_id)?;
                    return Ok((id, None, first));
                }
                let CowPage::Leaf { mut entries, .. } = candidate else {
                    unreachable!()
                };
                let mid = split_index_by_bytes(&entries, |k, v| 8 + k.len() + v.len())?;
                let right_entries = entries.split_off(mid);
                let left_entries = entries;
                let left_first = left_entries[0].0.clone();
                let right_first = right_entries[0].0.clone();
                let left = CowPage::Leaf {
                    tree,
                    entries: left_entries,
                };
                let right = CowPage::Leaf {
                    tree,
                    entries: right_entries,
                };
                let left_id = self.write_new_page(left)?;
                let right_id = self.write_new_page(right)?;
                self.retire_page(page_id)?;
                Ok((left_id, Some((right_first, right_id)), left_first))
            }
            CowPage::Internal { tree: pt, children } => {
                if *pt != tree {
                    return Err(invalid_meta("COW tree kind mismatch"));
                }
                let mut new_children = children.clone();
                let mut idx = new_children
                    .partition_point(|(k, _)| k.as_slice() <= key)
                    .saturating_sub(1);
                if key < new_children[0].0.as_slice() {
                    idx = 0;
                }
                let child_id = new_children[idx].1;
                let (new_child, split, child_first) =
                    self.insert_rec(child_id, tree, key, value)?;
                new_children[idx] = (child_first, new_child);
                if let Some((sep, right_id)) = split {
                    new_children.insert(idx + 1, (sep, right_id));
                }
                let first = new_children[0].0.clone();
                let candidate = CowPage::Internal {
                    tree,
                    children: new_children,
                };
                if cow_page_fits(&candidate)? {
                    let id = self.write_new_page(candidate)?;
                    self.retire_page(page_id)?;
                    return Ok((id, None, first));
                }
                let CowPage::Internal { mut children, .. } = candidate else {
                    unreachable!()
                };
                let mid = split_index_by_bytes(&children, |k, _| 8 + k.len())?;
                let right_children = children.split_off(mid);
                let left_children = children;
                let left_first = left_children[0].0.clone();
                let right_first = right_children[0].0.clone();
                let left = CowPage::Internal {
                    tree,
                    children: left_children,
                };
                let right = CowPage::Internal {
                    tree,
                    children: right_children,
                };
                let left_id = self.write_new_page(left)?;
                let right_id = self.write_new_page(right)?;
                self.retire_page(page_id)?;
                Ok((left_id, Some((right_first, right_id)), left_first))
            }
        }
    }

    fn insert_key(&mut self, tree: CowTree, key: &[u8], value: &[u8]) -> io::Result<()> {
        let root = self.root_id(tree);
        if root == COW_ROOT_NONE {
            let leaf = CowPage::Leaf {
                tree,
                entries: vec![(key.to_vec(), value.to_vec())],
            };
            let id = self.write_new_page(leaf)?;
            self.set_root_id(tree, id);
            return Ok(());
        }
        let (new_root, split, left_first) = self.insert_rec(root, tree, key, value)?;
        if let Some((sep, right_id)) = split {
            let new_root_page = CowPage::Internal {
                tree,
                children: vec![(left_first.clone(), new_root), (sep, right_id)],
            };
            let root_id = self.write_new_page(new_root_page)?;
            self.set_root_id(tree, root_id);
        } else {
            self.set_root_id(tree, new_root);
        }
        Ok(())
    }

    fn remove_rec(
        &mut self,
        page_id: u32,
        tree: CowTree,
        key: &[u8],
        changed: &mut bool,
    ) -> io::Result<(Option<u32>, Option<Vec<u8>>)> {
        let page = self.read_page(page_id)?;
        match &*page {
            CowPage::Leaf { tree: pt, entries } => {
                if *pt != tree {
                    return Err(invalid_meta("COW tree kind mismatch"));
                }
                let mut new_entries = entries.clone();
                let idx = new_entries.binary_search_by(|(k, _)| k.as_slice().cmp(key));
                let Ok(i) = idx else {
                    let first = new_entries.first().map(|(k, _)| k.clone());
                    return Ok((Some(page_id), first));
                };
                *changed = true;
                new_entries.remove(i);
                if new_entries.is_empty() {
                    self.retire_page(page_id)?;
                    return Ok((None, None));
                }
                let first = new_entries[0].0.clone();
                let leaf = CowPage::Leaf {
                    tree,
                    entries: new_entries,
                };
                let id = self.write_new_page(leaf)?;
                self.retire_page(page_id)?;
                Ok((Some(id), Some(first)))
            }
            CowPage::Internal { tree: pt, children } => {
                if *pt != tree {
                    return Err(invalid_meta("COW tree kind mismatch"));
                }
                let mut new_children = children.clone();
                let mut idx = new_children
                    .partition_point(|(k, _)| k.as_slice() <= key)
                    .saturating_sub(1);
                if key < new_children[0].0.as_slice() {
                    idx = 0;
                }
                let child_id = new_children[idx].1;
                let (maybe_child, maybe_first) =
                    self.remove_rec(child_id, tree, key, changed)?;
                if !*changed {
                    return Ok((Some(page_id), Some(new_children[0].0.clone())));
                }
                match (maybe_child, maybe_first) {
                    (Some(new_child), Some(first)) => {
                        new_children[idx] = (first, new_child);
                    }
                    (None, _) => {
                        new_children.remove(idx);
                    }
                    _ => return Err(invalid_meta("COW child state inconsistent")),
                }
                if new_children.is_empty() {
                    self.retire_page(page_id)?;
                    return Ok((None, None));
                }
                if new_children.len() == 1 {
                    let (first, child) = new_children.pop().unwrap();
                    self.retire_page(page_id)?;
                    return Ok((Some(child), Some(first)));
                }
                let first = new_children[0].0.clone();
                let internal = CowPage::Internal {
                    tree,
                    children: new_children,
                };
                let id = self.write_new_page(internal)?;
                self.retire_page(page_id)?;
                Ok((Some(id), Some(first)))
            }
        }
    }

    fn remove_key(&mut self, tree: CowTree, key: &[u8]) -> io::Result<bool> {
        let root = self.root_id(tree);
        if root == COW_ROOT_NONE {
            return Ok(false);
        }
        let mut changed = false;
        let (maybe_root, _) = self.remove_rec(root, tree, key, &mut changed)?;
        if changed {
            self.set_root_id(tree, maybe_root.unwrap_or(COW_ROOT_NONE));
        }
        Ok(changed)
    }

    fn remove_batch_rec(
        &mut self,
        page_id: u32,
        tree: CowTree,
        keys: &[Vec<u8>],
    ) -> io::Result<(Option<u32>, Option<Vec<u8>>, bool)> {
        let page = self.read_page(page_id)?;
        match &*page {
            CowPage::Leaf { tree: pt, entries } => {
                if *pt != tree {
                    return Err(invalid_meta("COW tree kind mismatch"));
                }
                let mut new_entries = entries.clone();
                let mut removed = 0usize;
                for key in keys {
                    match new_entries.binary_search_by(|(k, _)| k.as_slice().cmp(key.as_slice())) {
                        Ok(i) => {
                            new_entries.remove(i);
                            removed += 1;
                        }
                        Err(_) => {
                            return Err(invalid_meta("COW batch delete key missing"));
                        }
                    }
                }
                if removed == 0 {
                    return Ok((Some(page_id), Some(entries[0].0.clone()), false));
                }
                self.retire_page(page_id)?;
                if new_entries.is_empty() {
                    return Ok((None, None, true));
                }
                let first = new_entries[0].0.clone();
                let leaf = CowPage::Leaf {
                    tree,
                    entries: new_entries,
                };
                let id = self.write_new_page(leaf)?;
                Ok((Some(id), Some(first), true))
            }
            CowPage::Internal { tree: pt, children } => {
                if *pt != tree {
                    return Err(invalid_meta("COW tree kind mismatch"));
                }
                let mut new_children: Vec<(Vec<u8>, u32)> = Vec::with_capacity(children.len());
                let mut changed = false;
                let mut pos = 0usize;
                for (i, (child_first, child_id)) in children.iter().enumerate() {
                    let next_first = children.get(i + 1).map(|(k, _)| k.as_slice());
                    if pos >= keys.len() {
                        new_children.push((child_first.clone(), *child_id));
                        continue;
                    }
                    if keys[pos].as_slice() < child_first.as_slice() {
                        return Err(invalid_meta("COW batch delete key before child range"));
                    }
                    let start = pos;
                    while pos < keys.len()
                        && next_first.map_or(true, |hi| keys[pos].as_slice() < hi)
                    {
                        pos += 1;
                    }
                    if start == pos {
                        new_children.push((child_first.clone(), *child_id));
                        continue;
                    }
                    let (maybe_child, maybe_first, child_changed) =
                        self.remove_batch_rec(*child_id, tree, &keys[start..pos])?;
                    if !child_changed {
                        new_children.push((child_first.clone(), *child_id));
                        continue;
                    }
                    changed = true;
                    if let Some(new_id) = maybe_child {
                        let first = maybe_first.unwrap_or_else(|| child_first.clone());
                        new_children.push((first, new_id));
                    }
                }
                if pos != keys.len() {
                    return Err(invalid_meta("COW batch delete key after child range"));
                }
                if !changed {
                    return Ok((Some(page_id), Some(children[0].0.clone()), false));
                }
                self.retire_page(page_id)?;
                if new_children.is_empty() {
                    return Ok((None, None, true));
                }
                if new_children.len() == 1 {
                    let (first, child) = new_children.pop().unwrap();
                    return Ok((Some(child), Some(first), true));
                }
                let first = new_children[0].0.clone();
                let internal = CowPage::Internal {
                    tree,
                    children: new_children,
                };
                let id = self.write_new_page(internal)?;
                Ok((Some(id), Some(first), true))
            }
        }
    }

    fn remove_keys_batch(&mut self, tree: CowTree, mut keys: Vec<Vec<u8>>) -> io::Result<()> {
        if keys.is_empty() {
            return Ok(());
        }
        keys.sort_unstable();
        keys.dedup();
        let root = self.root_id(tree);
        if root == COW_ROOT_NONE {
            return Err(invalid_meta("COW batch delete on empty tree"));
        }
        let (maybe_root, _, changed) = self.remove_batch_rec(root, tree, &keys)?;
        if changed {
            self.set_root_id(tree, maybe_root.unwrap_or(COW_ROOT_NONE));
        }
        Ok(())
    }

    fn chunk_leaf_entries(
        &mut self,
        tree: CowTree,
        entries: Vec<(Vec<u8>, Vec<u8>)>,
    ) -> io::Result<Vec<(Vec<u8>, u32)>> {
        let mut out = Vec::new();
        let mut group: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut bytes = COW_PAGE_HDR;
        for entry in entries {
            if entry.0.len() > MAX_PATH_LEN + MAX_XATTR_NAME + 1
                || entry.1.len() > u16::MAX as usize
            {
                return Err(invalid_meta("COW leaf entry too large"));
            }
            let entry_len = 4 + entry.0.len() + 4 + entry.1.len();
            if entry_len + COW_PAGE_HDR > COW_PAGE_SIZE {
                return Err(invalid_meta("COW entry does not fit a page"));
            }
            if !group.is_empty()
                && (bytes + entry_len > COW_PAGE_SIZE || group.len() >= u16::MAX as usize)
            {
                let first = group[0].0.clone();
                let leaf = CowPage::Leaf {
                    tree,
                    entries: std::mem::take(&mut group),
                };
                let id = self.write_new_page(leaf)?;
                out.push((first, id));
                bytes = COW_PAGE_HDR;
            }
            bytes += entry_len;
            group.push(entry);
        }
        if !group.is_empty() {
            let first = group[0].0.clone();
            let leaf = CowPage::Leaf {
                tree,
                entries: group,
            };
            let id = self.write_new_page(leaf)?;
            out.push((first, id));
        }
        Ok(out)
    }

    fn chunk_internal_children(
        &mut self,
        tree: CowTree,
        children: Vec<(Vec<u8>, u32)>,
    ) -> io::Result<Vec<(Vec<u8>, u32)>> {
        let mut groups: Vec<Vec<(Vec<u8>, u32)>> = Vec::new();
        let mut group: Vec<(Vec<u8>, u32)> = Vec::new();
        let mut bytes = COW_PAGE_HDR;
        for child in children {
            if child.0.len() > MAX_PATH_LEN + MAX_XATTR_NAME + 1 {
                return Err(invalid_meta("COW separator key too large"));
            }
            let entry_len = 4 + child.0.len() + 4;
            if entry_len + COW_PAGE_HDR > COW_PAGE_SIZE {
                return Err(invalid_meta("COW separator does not fit a page"));
            }
            if !group.is_empty()
                && (bytes + entry_len > COW_PAGE_SIZE || group.len() >= u16::MAX as usize)
            {
                groups.push(std::mem::take(&mut group));
                bytes = COW_PAGE_HDR;
            }
            bytes += entry_len;
            group.push(child);
        }
        if !group.is_empty() {
            groups.push(group);
        }
        // Never leave a trailing one-child internal node: move a child from
        // the previous page (two entries always fit a page).
        let n = groups.len();
        if n >= 2 && groups[n - 1].len() == 1 && groups[n - 2].len() >= 2 {
            let moved = groups[n - 2].pop().unwrap();
            groups[n - 1].insert(0, moved);
        }
        let mut out = Vec::with_capacity(groups.len());
        for group in groups {
            let first = group[0].0.clone();
            let internal = CowPage::Internal {
                tree,
                children: group,
            };
            let id = self.write_new_page(internal)?;
            out.push((first, id));
        }
        Ok(out)
    }

    fn insert_batch_rec(
        &mut self,
        page_id: u32,
        tree: CowTree,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> io::Result<Vec<(Vec<u8>, u32)>> {
        let page = self.read_page(page_id)?;
        match &*page {
            CowPage::Leaf { tree: pt, entries: old } => {
                if *pt != tree {
                    return Err(invalid_meta("COW tree kind mismatch"));
                }
                if entries.is_empty() {
                    return Ok(vec![(old[0].0.clone(), page_id)]);
                }
                let mut merged: Vec<(Vec<u8>, Vec<u8>)> =
                    Vec::with_capacity(old.len() + entries.len());
                let mut i = 0usize;
                let mut j = 0usize;
                while i < old.len() || j < entries.len() {
                    match (old.get(i), entries.get(j)) {
                        (Some(a), Some(b)) => match a.0.cmp(&b.0) {
                            std::cmp::Ordering::Less => {
                                merged.push(a.clone());
                                i += 1;
                            }
                            std::cmp::Ordering::Greater => {
                                merged.push(b.clone());
                                j += 1;
                            }
                            std::cmp::Ordering::Equal => {
                                return Err(invalid_meta("COW batch insert duplicate key"));
                            }
                        },
                        (Some(a), None) => {
                            merged.push(a.clone());
                            i += 1;
                        }
                        (None, Some(b)) => {
                            merged.push(b.clone());
                            j += 1;
                        }
                        (None, None) => break,
                    }
                }
                let pages = self.chunk_leaf_entries(tree, merged)?;
                self.retire_page(page_id)?;
                Ok(pages)
            }
            CowPage::Internal { tree: pt, children } => {
                if *pt != tree {
                    return Err(invalid_meta("COW tree kind mismatch"));
                }
                let mut new_children: Vec<(Vec<u8>, u32)> = Vec::new();
                let mut pos = 0usize;
                for (i, (child_first, child_id)) in children.iter().enumerate() {
                    let next_first = children.get(i + 1).map(|(k, _)| k.as_slice());
                    let start = pos;
                    while pos < entries.len()
                        && next_first.map_or(true, |hi| entries[pos].0.as_slice() < hi)
                    {
                        pos += 1;
                    }
                    if start == pos {
                        new_children.push((child_first.clone(), *child_id));
                    } else {
                        let pages = self.insert_batch_rec(*child_id, tree, &entries[start..pos])?;
                        new_children.extend(pages);
                    }
                }
                if pos != entries.len() {
                    return Err(invalid_meta("COW batch insert key after child range"));
                }
                let pages = self.chunk_internal_children(tree, new_children)?;
                self.retire_page(page_id)?;
                Ok(pages)
            }
        }
    }

    fn insert_entries_batch(
        &mut self,
        tree: CowTree,
        mut entries: Vec<(Vec<u8>, Vec<u8>)>,
    ) -> io::Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        for pair in entries.windows(2) {
            if pair[0].0 >= pair[1].0 {
                return Err(invalid_meta("COW batch insert duplicate key"));
            }
        }
        let root = self.root_id(tree);
        if root == COW_ROOT_NONE {
            let built = self.bulk_build_tree(tree, entries)?;
            self.set_root_id(tree, built.unwrap_or(COW_ROOT_NONE));
            return Ok(());
        }
        let mut pages = self.insert_batch_rec(root, tree, &entries)?;
        while pages.len() > 1 {
            pages = self.chunk_internal_children(tree, pages)?;
        }
        self.set_root_id(tree, pages[0].1);
        Ok(())
    }

    fn write_blob(&mut self, data: &[u8]) -> io::Result<(u32, u32, u32, bool)> {
        #[cfg(test)]
        if self.fail_blob_write {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "injected COW blob write failure",
            ));
        }
        let crc = cow_crc32(data);
        let count = if data.is_empty() {
            0
        } else {
            data.len().div_ceil(COW_PAGE_PAYLOAD)
        };
        if count == 0 {
            return Ok((COW_ROOT_NONE, 0, crc, false));
        }
        if let Some(first) = self.alloc_contiguous(count)? {
            let mut raw = vec![0u8; count * COW_PAGE_SIZE];
            for i in 0..count {
                let start = i * COW_PAGE_PAYLOAD;
                let end = (start + COW_PAGE_PAYLOAD).min(data.len());
                let next = if i + 1 < count {
                    first + i as u32 + 1
                } else {
                    COW_ROOT_NONE
                };
                let page = encode_blob_page_contiguous(next, &data[start..end]);
                raw[i * COW_PAGE_SIZE..(i + 1) * COW_PAGE_SIZE].copy_from_slice(&page);
            }
            let mut off = 0usize;
            for i in 0..count {
                let page = raw[off..off + COW_PAGE_SIZE].to_vec();
                self.pending_blob_insert(first + i as u32, Arc::new(page));
                off += COW_PAGE_SIZE;
            }
            return Ok((first, data.len() as u32, crc, true));
        }
        let mut ids = Vec::with_capacity(count);
        for _ in 0..count {
            ids.push(self.alloc_page()?);
        }
        for i in 0..count {
            let start = i * COW_PAGE_PAYLOAD;
            let end = (start + COW_PAGE_PAYLOAD).min(data.len());
            let next = if i + 1 < count {
                ids[i + 1]
            } else {
                COW_ROOT_NONE
            };
            let buf = encode_blob_page(next, &data[start..end]);
            self.pending_blob_insert(ids[i], Arc::new(buf));
        }
        Ok((ids[0], data.len() as u32, crc, false))
    }

    fn read_blob_contiguous(
        &self,
        first: u32,
        len: u32,
        crc: u32,
        count: usize,
    ) -> io::Result<Vec<u8>> {
        if first == COW_ROOT_NONE || first as usize + count > self.header.next_page as usize {
            return Err(invalid_meta("COW contiguous blob out of range"));
        }
        let mut raw = Vec::with_capacity(count * COW_PAGE_SIZE);
        let mut any_override = false;
        let mut any_raw_cached = false;
        for i in 0..count {
            let id = first + i as u32;
            if self.inflight_blob_raw.contains_key(&id)
                || self.pending_blob_raw.contains_key(&id)
            {
                any_override = true;
                break;
            }
            if self.raw_cache.borrow().contains(id) {
                any_raw_cached = true;
            }
        }
        if any_override || any_raw_cached {
            for i in 0..count {
                let id = first + i as u32;
                let page = self.read_physical_raw(id)?;
                raw.extend_from_slice(&page);
            }
        } else {
            let off = self.write_offset(first)?;
            raw.resize(count * COW_PAGE_SIZE, 0);
            cow_read_at(&self.file, off, &mut raw)?;
            CowIoStats::add(&self.stats.remote_reads, 1);
            CowIoStats::add(
                &self.stats.remote_read_bytes,
                (count * COW_PAGE_SIZE) as u64,
            );

        }
        let mut out = Vec::with_capacity(len as usize);
        for i in 0..count {
            let page = &raw[i * COW_PAGE_SIZE..(i + 1) * COW_PAGE_SIZE];
            let (next, data) = decode_blob_page(page)?;
            let expected_next = if i + 1 < count {
                first + i as u32 + 1
            } else {
                COW_ROOT_NONE
            };
            if next != expected_next {
                return Err(invalid_meta("COW contiguous blob chain mismatch"));
            }
            let take = (len as usize - out.len()).min(COW_PAGE_PAYLOAD);
            out.extend_from_slice(&data[..take]);
            if out.len() == len as usize {
                break;
            }
        }
        if out.len() != len as usize {
            return Err(invalid_meta("truncated COW contiguous blob"));
        }
        if cow_crc32(&out) != crc {
            return Err(invalid_meta("COW blob CRC mismatch"));
        }
        Ok(out)
    }

    fn read_blob(&self, first: u32, len: u32, crc: u32) -> io::Result<Vec<u8>> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(len as usize);
        let mut page_id = first;
        let mut seen = CowSet::default();
        while out.len() < len as usize {
            if page_id == COW_ROOT_NONE
                || page_id >= self.header.next_page
                || !seen.insert(page_id)
            {
                return Err(invalid_meta("COW blob page id out of range"));
            }
            let raw = self.read_physical_raw(page_id)?;
            let (next, data) = decode_blob_page(&raw)?;
            let take = (len as usize - out.len()).min(COW_PAGE_PAYLOAD);
            out.extend_from_slice(&data[..take]);
            if out.len() < len as usize {
                if next == COW_ROOT_NONE {
                    return Err(invalid_meta("truncated COW blob"));
                }
                page_id = next;
            }
        }
        if cow_crc32(&out) != crc {
            return Err(invalid_meta("COW blob CRC mismatch"));
        }
        Ok(out)
    }

    fn write_xattr_value(&mut self, value: &[u8]) -> io::Result<CowXattrVal> {
        if value.len() <= COW_XATTR_INLINE_MAX {
            Ok(CowXattrVal::Inline(value.to_vec()))
        } else {
            let (first, len, crc, contiguous) = self.write_blob(value)?;
            self.blob_cache.borrow_mut().insert(
                first,
                len,
                crc,
                Arc::new(value.to_vec()),
            );
            Ok(CowXattrVal::Blob {
                first,
                len,
                crc,
                contiguous,
                shared: false,
            })
        }
    }

    fn read_blob_value(
        &self,
        first: u32,
        len: u32,
        crc: u32,
        contiguous: bool,
    ) -> io::Result<Arc<Vec<u8>>> {
        if let Some(hit) = self.blob_cache.borrow().get(first, len, crc) {
            return Ok(hit);
        }
        let data = if contiguous {
            let count = (len as usize).div_ceil(COW_PAGE_PAYLOAD);
            self.read_blob_contiguous(first, len, crc, count)?
        } else {
            self.read_blob(first, len, crc)?
        };
        let data = Arc::new(data);
        self.blob_cache
            .borrow_mut()
            .insert(first, len, crc, data.clone());
        Ok(data)
    }

    fn xattr_value_bytes(&self, val: &CowXattrVal) -> io::Result<Option<Vec<u8>>> {
        match val {
            CowXattrVal::Inline(v) => Ok(Some(v.clone())),
            CowXattrVal::Blob { first, len, crc, contiguous, .. } => {
                let data = self.read_blob_value(*first, *len, *crc, *contiguous)?;
                Ok(Some((*data).clone()))
            }
            CowXattrVal::Masked => Ok(None),
        }
    }

    fn xattr_state_uncached(&self, rel: &[u8], name: &[u8]) -> io::Result<XattrState> {
        if let Some(None) = self.path_cache.borrow().get(rel) {
            return Ok(XattrState::Absent);
        }
        if self.lookup_raw(CowTree::Meta, rel)?.is_none() {
            self.path_cache.borrow_mut().insert(rel.to_vec(), None);
            return Ok(XattrState::Absent);
        }
        let key = xattr_tree_key(rel, name);
        let Some(raw) = self.lookup_raw(CowTree::Xattr, &key)? else {
            return Ok(XattrState::Absent);
        };
        let val = CowXattrVal::decode(&raw)?;
        match val {
            CowXattrVal::Masked => Ok(XattrState::Masked),
            _ => Ok(XattrState::Present(name.len() + val.value_len() + 8)),
        }
    }

    pub(super) fn xattr_state(&self, rel: &[u8], name: &[u8]) -> io::Result<XattrState> {
        if !valid_meta_path(rel) || !valid_meta_xattr_name(name) {
            return Err(einval());
        }
        self.check_commit_health()?;
        self.xattr_state_uncached(rel, name)
    }

    pub(super) fn get_xattr(&self, rel: &[u8], name: &[u8]) -> io::Result<Option<Vec<u8>>> {
        if !valid_meta_path(rel) || !valid_meta_xattr_name(name) {
            return Err(einval());
        }
        self.check_commit_health()?;
        if let Some(None) = self.path_cache.borrow().get(rel) {
            return Ok(None);
        }
        if self.lookup_raw(CowTree::Meta, rel)?.is_none() {
            self.path_cache.borrow_mut().insert(rel.to_vec(), None);
            return Ok(None);
        }
        let key = xattr_tree_key(rel, name);
        let Some(raw) = self.lookup_raw(CowTree::Xattr, &key)? else {
            return Ok(None);
        };
        let val = CowXattrVal::decode(&raw)?;
        self.xattr_value_bytes(&val)
    }

    pub(super) fn list_xattrs(&self, rel: &[u8]) -> io::Result<(Vec<Vec<u8>>, HashSet<Vec<u8>>)> {
        if !valid_meta_path(rel) {
            return Err(einval());
        }
        self.check_commit_health()?;
        if let Some(None) = self.path_cache.borrow().get(rel) {
            return Ok((Vec::new(), HashSet::new()));
        }
        if self.lookup_raw(CowTree::Meta, rel)?.is_none() {
            self.path_cache.borrow_mut().insert(rel.to_vec(), None);
            return Ok((Vec::new(), HashSet::new()));
        }
        let (lo, hi) = xattr_range_bounds(rel);
        let mut entries = Vec::new();
        self.collect_range(CowTree::Xattr, Some(&lo), Some(&hi), &mut entries)?;
        let mut present = Vec::new();
        let mut removed = HashSet::new();
        for (key, raw) in entries {
            if !key.starts_with(&lo) {
                continue;
            }
            let name = key[lo.len()..].to_vec();
            let val = CowXattrVal::decode(&raw)?;
            match val {
                CowXattrVal::Masked => {
                    removed.insert(name);
                }
                _ => present.push(name),
            }
        }
        Ok((present, removed))
    }

    pub(super) fn get_meta(&self, rel: &[u8]) -> io::Result<Option<MetaFields>> {
        if !valid_meta_path(rel) {
            return Err(einval());
        }
        self.check_commit_health()?;
        if let Some(hit) = self.path_cache.borrow().get(rel) {
            CowIoStats::add(&self.stats.cache_hits, 1);
            return Ok(hit);
        }
        let result = match self.lookup_raw(CowTree::Meta, rel)? {
            Some(encoded) => {
                let raw = self.decode_meta_leaf_value(&encoded)?;
                Some(decode_override_meta(&raw)?)
            }
            None => None,
        };
        self.path_cache.borrow_mut().insert(rel.to_vec(), result.clone());
        Ok(result)
    }

    pub(super) fn get_redirect(&self, rel: &[u8]) -> io::Result<Option<Vec<u8>>> {
        Ok(self.get_meta(rel)?.and_then(|m| m.redirect))
    }

    #[cfg(test)]
    pub(super) fn get_override(&self, rel: &[u8]) -> io::Result<Option<Override>> {
        if !valid_meta_path(rel) {
            return Err(einval());
        }
        self.check_commit_health()?;
        if let Some(None) = self.path_cache.borrow().get(rel) {
            return Ok(None);
        }
        let Some(encoded) = self.lookup_raw(CowTree::Meta, rel)? else {
            self.path_cache.borrow_mut().insert(rel.to_vec(), None);
            return Ok(None);
        };
        let raw = self.decode_meta_leaf_value(&encoded)?;
        let fields = decode_override_meta(&raw)?;
        let (lo, hi) = xattr_range_bounds(rel);
        let mut entries = Vec::new();
        self.collect_range(CowTree::Xattr, Some(&lo), Some(&hi), &mut entries)?;
        let mut xattrs = HashMap::new();
        let mut removed = HashSet::new();
        for (key, raw) in entries {
            if !key.starts_with(&lo) {
                continue;
            }
            let name = key[lo.len()..].to_vec();
            if !valid_meta_xattr_name(&name) {
                return Err(invalid_meta("invalid COW xattr key"));
            }
            let val = CowXattrVal::decode(&raw)?;
            match val {
                CowXattrVal::Masked => {
                    removed.insert(name);
                }
                _ => {
                    let value = self
                        .xattr_value_bytes(&val)?
                        .ok_or_else(|| invalid_meta("missing COW xattr value"))?;
                    xattrs.insert(name, value);
                }
            }
        }
        if xattrs.keys().any(|name| removed.contains(name)) {
            return Err(invalid_meta("xattr is both set and removed"));
        }
        Ok(Some(Override {
            uid: fields.uid,
            gid: fields.gid,
            mode: fields.mode,
            redirect: fields.redirect,
            xattrs,
            xattr_removed: removed,
        }))
    }

    pub(super) fn update_meta_fields(
        &mut self,
        rel: &[u8],
        f: impl FnOnce(&mut MetaFields),
    ) -> io::Result<()> {
        self.with_internal_tx(|s| s.update_meta_fields_inner(rel, f))
    }

    pub(super) fn update_meta_fields_paths(
        &mut self,
        paths: &[Vec<u8>],
        fields: &MetaFields,
    ) -> io::Result<()> {
        self.with_internal_tx(|s| {
            for rel in paths {
                s.update_meta_fields_inner(rel, |f| {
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
                        f.redirect = fields.redirect.clone();
                    }
                })?;
            }
            Ok(())
        })
    }

    #[cfg(test)]
    pub(super) fn update_meta_fields_with(
        &mut self,
        paths: &[Vec<u8>],
        mut f: impl FnMut(&mut MetaFields),
    ) -> io::Result<()> {
        self.with_internal_tx(|s| {
            for rel in paths {
                s.update_meta_fields_inner(rel, |fields| f(fields))?;
            }
            Ok(())
        })
    }

    fn update_meta_fields_inner(
        &mut self,
        rel: &[u8],
        f: impl FnOnce(&mut MetaFields),
    ) -> io::Result<()> {
        if !valid_meta_path(rel) {
            return Err(einval());
        }
        self.check_commit_health()?;
        let existing_encoded = self.lookup_raw(CowTree::Meta, rel)?;
        let existing_logical = match existing_encoded.as_deref() {
            Some(v) => Some(self.decode_meta_leaf_value(v)?),
            None => None,
        };
        let mut fields = if let Some(raw) = existing_logical.as_deref() {
            decode_override_meta(raw)?
        } else {
            if self.header.live_paths as usize >= MAX_META_ENTRIES {
                return Err(io::Error::from_raw_os_error(libc::ENOSPC));
            }
            MetaFields::default()
        };
        f(&mut fields);
        if let Some(lower) = &fields.redirect {
            if !valid_redirect_target(lower) {
                return Err(einval());
            }
        }
        if fields.uid.is_none()
            && fields.gid.is_none()
            && fields.mode.is_none()
            && fields.redirect.is_none()
        {
            if existing_encoded.is_none() {
                return Ok(());
            }
            if !self.path_has_any_xattr(rel)? {
                let old_encoded = existing_encoded.unwrap();
                let old_logical = self.decode_meta_leaf_value(&old_encoded)?;
                self.remove_key(CowTree::Meta, rel)?;
                self.retire_meta_overflow(&old_encoded)?;
                self.header.live_paths = self.header.live_paths.saturating_sub(1);
                self.header.meta_bytes = self
                    .header
                    .meta_bytes
                    .saturating_sub(cow_meta_entry_bytes(rel, &old_logical));
                self.path_cache.borrow_mut().remove(rel);
                return self.persist_header();
            }
        }
        let mut raw = Vec::new();
        encode_meta_fields(&mut raw, &fields);
        let new_meta_bytes = match &existing_logical {
            Some(old_raw) => self
                .header
                .meta_bytes
                .saturating_sub(old_raw.len() as u64)
                .saturating_add(raw.len() as u64),
            None => self
                .header
                .meta_bytes
                .saturating_add(cow_meta_entry_bytes(rel, &raw)),
        };
        if !cow_snapshot_within(new_meta_bytes, self.header.xattr_bytes) {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        let leaf_value = self.encode_meta_leaf_value(rel, &raw)?;
        if !(existing_encoded.is_some()
            && self.update_existing_in_place(CowTree::Meta, rel, &leaf_value)?)
        {
            self.insert_key(CowTree::Meta, rel, &leaf_value)?;
        }
        if let Some(old_encoded) = existing_encoded.as_deref() {
            self.retire_meta_overflow(old_encoded)?;
        }
        self.header.meta_bytes = new_meta_bytes;
        if existing_encoded.is_none() {
            self.header.live_paths = self.header.live_paths.saturating_add(1);
        }
        if fields.redirect.is_some() && self.header.flags & META_HDR_FLAG_REDIRECTS == 0 {
            self.header.flags |= META_HDR_FLAG_REDIRECTS;
        }
        self.path_cache
            .borrow_mut()
            .insert(rel.to_vec(), Some(fields));
        self.persist_header()
    }

    pub(super) fn update_xattr(&mut self, rel: &[u8], op: XattrOp) -> io::Result<()> {
        self.with_internal_tx(|s| s.update_xattr_inner(rel, op))
    }

    pub(super) fn update_xattr_paths(
        &mut self,
        paths: &[Vec<u8>],
        op: &XattrOp,
    ) -> io::Result<()> {
        self.with_internal_tx(|s| {
            for rel in paths {
                s.update_xattr_inner(rel, op.clone())?;
            }
            Ok(())
        })
    }

    pub(super) fn get_hardlink_aliases(
        &self,
        rel: &[u8],
    ) -> io::Result<Option<Vec<Vec<u8>>>> {
        match self.get_xattr(rel, HARDLINK_XATTR)? {
            Some(raw) => decode_hardlink_paths(&raw).map(Some),
            None => Ok(None),
        }
    }

    pub(super) fn update_hardlink_aliases(
        &mut self,
        paths: &[Vec<u8>],
        encoded: &[u8],
    ) -> io::Result<()> {
        let op = XattrOp::Set(HARDLINK_XATTR.to_vec(), encoded.to_vec());
        self.update_xattr_paths(paths, &op)
    }

    pub(super) fn hardlink_groups_under(&self, rel: &[u8]) -> io::Result<Vec<Vec<Vec<u8>>>> {
        let mut entries = Vec::new();
        let (lo, hi) = xattr_range_bounds(rel);
        self.collect_range(CowTree::Xattr, Some(&lo), Some(&hi), &mut entries)?;
        let mut child = rel.to_vec();
        child.push(b'/');
        let upper = prefix_upper(&child);
        self.collect_range(CowTree::Xattr, Some(&child), upper.as_deref(), &mut entries)?;
        let mut groups = Vec::new();
        for (key, raw) in entries {
            let Some(nul) = key.iter().position(|b| *b == 0) else {
                continue;
            };
            if &key[nul + 1..] != HARDLINK_XATTR {
                continue;
            }
            let val = CowXattrVal::decode(&raw)?;
            let Some(value) = self.xattr_value_bytes(&val)? else {
                continue;
            };
            groups.push(decode_hardlink_paths(&value)?);
        }
        Ok(groups)
    }

    fn update_xattr_inner(&mut self, rel: &[u8], op: XattrOp) -> io::Result<()> {
        if !valid_meta_path(rel) {
            return Err(einval());
        }
        self.check_commit_health()?;
        let name = op.name().to_vec();
        if !valid_meta_xattr_name(&name) {
            return Err(io::Error::from_raw_os_error(libc::E2BIG));
        }
        if let XattrOp::Set(_, value) = &op {
            if value.len() > MAX_XATTR_VALUE {
                return Err(io::Error::from_raw_os_error(libc::E2BIG));
            }
        }
        let existing = self.lookup_raw(CowTree::Meta, rel)?;
        if existing.is_none() && self.header.live_paths as usize >= MAX_META_ENTRIES {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        let state = self.xattr_state_uncached(rel, &name)?;
        // Internal hard-link bookkeeping is stored as xattrs too; counting it
        // against the same byte budget bounds its replicated blob storage.
        let old_entry = old_entry_bytes(state, &name);
        let new_entry = op.new_entry_bytes();
        let new_xb = self
            .header
            .xattr_bytes
            .saturating_sub(old_entry as u64)
            .saturating_add(new_entry as u64);
        if new_xb > MAX_XATTR_BYTES as u64 {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        let mut default_meta = Vec::new();
        encode_meta_fields(&mut default_meta, &MetaFields::default());
        let new_meta_bytes = if existing.is_none() {
            self.header
                .meta_bytes
                .saturating_add(cow_meta_entry_bytes(rel, &default_meta))
        } else {
            self.header.meta_bytes
        };
        if !cow_snapshot_within(new_meta_bytes, new_xb) {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        let key = xattr_tree_key(rel, &name);
        let old_raw = self.lookup_raw(CowTree::Xattr, &key)?;
        let old_val = match old_raw.as_deref() {
            Some(raw) => Some(CowXattrVal::decode(raw)?),
            None => None,
        };
        if matches!(&op, XattrOp::Forget(_)) && old_val.is_none() {
            return Err(invalid_meta("missing virtual xattr"));
        }
        if existing.is_none() {
            let default_leaf = self.encode_meta_leaf_value(rel, &default_meta)?;
            self.insert_key(CowTree::Meta, rel, &default_leaf)?;
            self.header.live_paths = self.header.live_paths.saturating_add(1);
            self.header.meta_bytes = new_meta_bytes;
            self.path_cache
                .borrow_mut()
                .insert(rel.to_vec(), Some(MetaFields::default()));
        }
        let new_raw: Option<Vec<u8>> = match &op {
            XattrOp::Set(_, value) => Some(self.write_xattr_value(value)?.encode()),
            XattrOp::Mask(_) => Some(CowXattrVal::Masked.encode()),
            XattrOp::Forget(_) => None,
        };
        if let Some(CowXattrVal::Blob {
            first,
            len,
            contiguous,
            shared,
            ..
        }) = old_val
        {
            self.retire_blob_chain(first, len, contiguous, shared)?;
        }
        match new_raw {
            Some(raw) => {
                if !self.update_existing_in_place(CowTree::Xattr, &key, &raw)? {
                    self.insert_key(CowTree::Xattr, &key, &raw)?;
                }
            }
            None => {
                self.remove_key(CowTree::Xattr, &key)?;
            }
        }
        self.header.xattr_bytes = new_xb;
        self.header.meta_bytes = new_meta_bytes;
        if matches!(&op, XattrOp::Forget(_)) {
            let fields_empty = match &existing {
                Some(encoded) => {
                    let logical = self.decode_meta_leaf_value(encoded)?;
                    let fields = decode_override_meta(&logical)?;
                    fields.uid.is_none()
                        && fields.gid.is_none()
                        && fields.mode.is_none()
                        && fields.redirect.is_none()
                }
                None => true,
            };
            if fields_empty && !self.path_has_any_xattr(rel)? {
                let entry_bytes = match &existing {
                    Some(encoded) => {
                        let logical = self.decode_meta_leaf_value(encoded)?;
                        cow_meta_entry_bytes(rel, &logical)
                    }
                    None => cow_meta_entry_bytes(rel, &default_meta),
                };
                if existing.is_some() {
                    self.remove_key(CowTree::Meta, rel)?;
                }
                self.header.live_paths = self.header.live_paths.saturating_sub(1);
                self.header.meta_bytes = self
                    .header
                    .meta_bytes
                    .saturating_sub(entry_bytes);
                self.path_cache.borrow_mut().remove(rel);
            }
        }
        self.persist_header()
    }

    fn path_has_any_xattr(&self, rel: &[u8]) -> io::Result<bool> {
        let (lo, hi) = xattr_range_bounds(rel);
        let mut entries = Vec::new();
        self.collect_range(CowTree::Xattr, Some(&lo), Some(&hi), &mut entries)?;
        Ok(entries.iter().any(|(k, _)| k.starts_with(&lo)))
    }

    fn xattr_bytes_for_path(&self, rel: &[u8]) -> io::Result<u64> {
        let (lo, hi) = xattr_range_bounds(rel);
        let mut entries = Vec::new();
        self.collect_range(CowTree::Xattr, Some(&lo), Some(&hi), &mut entries)?;
        let mut bytes = 0u64;
        for (key, raw) in entries {
            if !key.starts_with(&lo) {
                continue;
            }
            let name = &key[lo.len()..];
            if !valid_meta_xattr_name(name) {
                return Err(invalid_meta("invalid COW xattr key"));
            }
            let val = CowXattrVal::decode(&raw)?;
            let state = match &val {
                CowXattrVal::Masked => XattrState::Masked,
                _ => XattrState::Present(name.len() + val.value_len() + 8),
            };
            bytes = bytes.saturating_add(old_entry_bytes(state, name) as u64);
        }
        Ok(bytes)
    }

    /// Seed a new hardlink name from the source path's metadata and xattr
    /// references. Immutable blob extents are shared; hardlink alias lists
    /// are maintained by the caller.
    pub(super) fn copy_override_entry(&mut self, src: &[u8], dst: &[u8]) -> io::Result<()> {
        self.with_internal_tx(|s| s.copy_override_entry_inner(src, dst))
    }

    fn copy_override_entry_inner(&mut self, src: &[u8], dst: &[u8]) -> io::Result<()> {
        self.check_commit_health()?;
        if !valid_meta_path(src) || !valid_meta_path(dst) {
            return Err(einval());
        }
        if src == dst {
            return Ok(());
        }
        let Some(src_encoded) = self.lookup_raw(CowTree::Meta, src)? else {
            return Ok(());
        };
        let dst_existing = self.lookup_raw(CowTree::Meta, dst)?;
        if dst_existing.is_none() && self.header.live_paths as usize >= MAX_META_ENTRIES {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        let old_dst_meta_bytes = match dst_existing.as_deref() {
            Some(encoded) => {
                let logical = self.decode_meta_leaf_value(encoded)?;
                cow_meta_entry_bytes(dst, &logical)
            }
            None => 0,
        };
        let old_dst_xb = if dst_existing.is_some() {
            self.xattr_bytes_for_path(dst)?
        } else {
            0
        };
        let src_logical = self.decode_meta_leaf_value(&src_encoded)?;
        let fields = decode_override_meta(&src_logical)?;
        let (src_lo, src_hi) = xattr_range_bounds(src);
        let mut entries = Vec::new();
        self.collect_range(CowTree::Xattr, Some(&src_lo), Some(&src_hi), &mut entries)?;
        // (name, dst_raw, source_mark, shared_blob_first, was_already_shared)
        let mut prepared: Vec<(
            Vec<u8>,
            Vec<u8>,
            Option<(Vec<u8>, Vec<u8>)>,
            Option<u32>,
            bool,
        )> = Vec::new();
        let mut total_xb = 0u64;
        for (key, raw) in entries {
            if !key.starts_with(&src_lo) {
                continue;
            }
            let name = key[src_lo.len()..].to_vec();
            if !valid_meta_xattr_name(&name) {
                return Err(invalid_meta("invalid COW xattr key"));
            }
            if is_internal_xattr_name(&name) {
                continue;
            }
            let val = CowXattrVal::decode(&raw)?;
            let state = match &val {
                CowXattrVal::Masked => XattrState::Masked,
                _ => XattrState::Present(name.len() + val.value_len() + 8),
            };
            total_xb = total_xb.saturating_add(old_entry_bytes(state, &name) as u64);
            match val {
                CowXattrVal::Inline(v) => {
                    prepared.push((name, CowXattrVal::Inline(v).encode(), None, None, false));
                }
                CowXattrVal::Masked => {
                    prepared.push((name, CowXattrVal::Masked.encode(), None, None, false));
                }
                CowXattrVal::Blob {
                    first,
                    len,
                    crc,
                    contiguous,
                    shared,
                } => {
                    let shared_val = CowXattrVal::Blob {
                        first,
                        len,
                        crc,
                        contiguous,
                        shared: true,
                    }
                    .encode();
                    let mark = if shared {
                        None
                    } else {
                        Some((key, shared_val.clone()))
                    };
                    prepared.push((name, shared_val, mark, Some(first), shared));
                }
            }
        }
        let mut dst_meta_raw = Vec::new();
        encode_meta_fields(&mut dst_meta_raw, &fields);
        let new_meta_bytes = self
            .header
            .meta_bytes
            .saturating_sub(old_dst_meta_bytes)
            .saturating_add(cow_meta_entry_bytes(dst, &dst_meta_raw));
        let new_xb = self
            .header
            .xattr_bytes
            .saturating_sub(old_dst_xb)
            .checked_add(total_xb)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::ENOSPC))?;
        if !cow_snapshot_within(new_meta_bytes, new_xb) || new_xb > MAX_XATTR_BYTES as u64 {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        let dst_meta_leaf = self.encode_meta_leaf_value(dst, &dst_meta_raw)?;
        if dst_existing.is_some() {
            self.remove_exact(dst)?;
        }
        for (_, _, mark, first, already_shared) in &prepared {
            if let Some((key, shared_val)) = mark {
                if !self.update_existing_in_place(CowTree::Xattr, key, shared_val)? {
                    self.insert_key(CowTree::Xattr, key, shared_val)?;
                }
            }
            if self.shared_refs_loaded {
                self.tx_mark_shared_refs();
                if let Some(first) = first {
                    let inc = if *already_shared { 1u32 } else { 2u32 };
                    let count = self.shared_refs.entry(*first).or_insert(0);
                    *count = count.saturating_add(inc);
                }
            }
        }
        self.insert_key(CowTree::Meta, dst, &dst_meta_leaf)?;
        for (name, raw, _, _, _) in &prepared {
            let key = xattr_tree_key(dst, name);
            self.insert_key(CowTree::Xattr, &key, raw)?;
        }
        // If dst existed, remove_exact above decremented the path count.
        self.header.live_paths = self.header.live_paths.saturating_add(1);
        self.header.meta_bytes = new_meta_bytes;
        self.header.xattr_bytes = new_xb;
        if fields.redirect.is_some() {
            self.header.flags |= META_HDR_FLAG_REDIRECTS;
        }
        self.path_cache.borrow_mut().insert(
            dst.to_vec(),
            Some(MetaFields {
                uid: fields.uid,
                gid: fields.gid,
                mode: fields.mode,
                redirect: fields.redirect,
            }),
        );
        self.persist_header()
    }

    #[cfg(test)]
    pub(super) fn put_override(&mut self, rel: &[u8], ov: &Override) -> io::Result<()> {
        self.with_internal_tx(|s| s.put_override_inner(rel, ov))
    }

    #[cfg(test)]
    fn put_override_inner(&mut self, rel: &[u8], ov: &Override) -> io::Result<()> {
        self.check_commit_health()?;
        if !valid_meta_path(rel) {
            return Err(einval());
        }
        let xb = override_xattr_bytes(ov);
        if xb > MAX_XATTR_BYTES {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        if let Some(lower) = &ov.redirect {
            if !valid_redirect_target(lower) {
                return Err(einval());
            }
        }
        let existing_encoded = self.lookup_raw(CowTree::Meta, rel)?;
        let existing_logical = match existing_encoded.as_deref() {
            Some(v) => Some(self.decode_meta_leaf_value(v)?),
            None => None,
        };
        if existing_encoded.is_none() && self.header.live_paths as usize >= MAX_META_ENTRIES {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        let old_xb = if existing_encoded.is_some() {
            self.xattr_bytes_for_path(rel)? as usize
        } else {
            0
        };
        let new_global = self
            .header
            .xattr_bytes
            .saturating_sub(old_xb as u64)
            .saturating_add(xb as u64);
        if new_global > MAX_XATTR_BYTES as u64 {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        let mut raw = Vec::new();
        encode_override_meta(&mut raw, ov);
        let new_meta_bytes = match &existing_logical {
            Some(old_raw) => self
                .header
                .meta_bytes
                .saturating_sub(old_raw.len() as u64)
                .saturating_add(raw.len() as u64),
            None => self
                .header
                .meta_bytes
                .saturating_add(cow_meta_entry_bytes(rel, &raw)),
        };
        if !cow_snapshot_within(new_meta_bytes, new_global) {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        let leaf_value = self.encode_meta_leaf_value(rel, &raw)?;
        self.header.meta_bytes = new_meta_bytes;
        if existing_encoded.is_none() {
            self.header.live_paths = self.header.live_paths.saturating_add(1);
        }
        self.insert_key(CowTree::Meta, rel, &leaf_value)?;
        if let Some(old_encoded) = existing_encoded.as_deref() {
            self.retire_meta_overflow(old_encoded)?;
        }
        let (lo, hi) = xattr_range_bounds(rel);
        let mut old_entries = Vec::new();
        self.collect_range(CowTree::Xattr, Some(&lo), Some(&hi), &mut old_entries)?;
        for (key, raw) in old_entries {
            if let CowXattrVal::Blob {
                first,
                len,
                contiguous,
                shared,
                ..
            } = CowXattrVal::decode(&raw)?
            {
                self.retire_blob_chain(first, len, contiguous, shared)?;
            }
            self.remove_key(CowTree::Xattr, &key)?;
        }
        for (name, value) in &ov.xattrs {
            let key = xattr_tree_key(rel, name);
            let val = self.write_xattr_value(value)?;
            self.insert_key(CowTree::Xattr, &key, &val.encode())?;
        }
        for name in &ov.xattr_removed {
            let key = xattr_tree_key(rel, name);
            self.insert_key(CowTree::Xattr, &key, &CowXattrVal::Masked.encode())?;
        }
        if ov.redirect.is_some() {
            self.header.flags |= META_HDR_FLAG_REDIRECTS;
        }
        self.header.xattr_bytes = new_global;
        self.path_cache.borrow_mut().insert(
            rel.to_vec(),
            Some(MetaFields {
                uid: ov.uid,
                gid: ov.gid,
                mode: ov.mode,
                redirect: ov.redirect.clone(),
            }),
        );
        self.persist_header()
    }

    pub(super) fn remove_exact(&mut self, rel: &[u8]) -> io::Result<()> {
        self.with_internal_tx(|s| s.remove_exact_inner(rel))
    }

    fn remove_exact_inner(&mut self, rel: &[u8]) -> io::Result<()> {
        self.check_commit_health()?;
        if !valid_meta_path(rel) {
            return Err(einval());
        }
        self.path_cache.borrow_mut().remove(rel);
        let existing = self.lookup_raw(CowTree::Meta, rel)?;
        if let Some(old_encoded) = existing.as_deref() {
            let old_logical = self.decode_meta_leaf_value(old_encoded)?;
            self.remove_key(CowTree::Meta, rel)?;
            self.retire_meta_overflow(old_encoded)?;
            self.header.live_paths = self.header.live_paths.saturating_sub(1);
            self.header.meta_bytes = self
                .header
                .meta_bytes
                .saturating_sub(cow_meta_entry_bytes(rel, &old_logical));
        }
        let (lo, hi) = xattr_range_bounds(rel);
        let mut entries = Vec::new();
        self.collect_range(CowTree::Xattr, Some(&lo), Some(&hi), &mut entries)?;
        if existing.is_none() && entries.is_empty() {
            return Ok(());
        }
        let mut removed_xb = 0u64;
        let mut keys = Vec::with_capacity(entries.len());
        for (key, raw) in entries {
            let val = CowXattrVal::decode(&raw)?;
            if let Some(name) = key.as_slice().strip_prefix(lo.as_slice()) {
                removed_xb = removed_xb.saturating_add(old_entry_bytes(
                    match &val {
                        CowXattrVal::Masked => XattrState::Masked,
                        _ => XattrState::Present(name.len() + val.value_len() + 8),
                    },
                    name,
                ) as u64);
            }
            if let CowXattrVal::Blob {
                first,
                len,
                contiguous,
                shared,
                ..
            } = val
            {
                self.retire_blob_chain(first, len, contiguous, shared)?;
            }
            keys.push(key);
        }
        self.remove_keys_batch(CowTree::Xattr, keys)?;
        self.header.xattr_bytes = self.header.xattr_bytes.saturating_sub(removed_xb);
        self.persist_header()
    }

    pub(super) fn remove_tree(&mut self, rel: &[u8]) -> io::Result<()> {
        self.with_internal_tx(|s| s.remove_tree_inner(rel))
    }

    fn remove_tree_inner(&mut self, rel: &[u8]) -> io::Result<()> {
        self.check_commit_health()?;
        if !valid_meta_path(rel) {
            return Err(einval());
        }
        if rel.is_empty() {
            return Err(einval());
        }
        self.path_cache.borrow_mut().clear();
        let (prefix_lo, prefix_hi) = meta_range_bounds(rel);
        let mut meta_entries = Vec::new();
        self.collect_range(
            CowTree::Meta,
            Some(rel),
            prefix_hi.as_deref(),
            &mut meta_entries,
        )?;
        meta_entries.retain(|(k, _)| k.as_slice() == rel || k.starts_with(&prefix_lo));
        let mut xattr_entries = Vec::new();
        self.collect_range(
            CowTree::Xattr,
            Some(rel),
            prefix_hi.as_deref(),
            &mut xattr_entries,
        )?;
        xattr_entries.retain(|(k, _)| match k.iter().position(|b| *b == 0) {
            Some(nul) => {
                let path = &k[..nul];
                path == rel || path.starts_with(&prefix_lo)
            }
            None => false,
        });
        if meta_entries.is_empty() && xattr_entries.is_empty() {
            return Ok(());
        }
        let mut removed_meta_bytes = 0u64;
        for (key, encoded) in &meta_entries {
            let logical = self.decode_meta_leaf_value(encoded)?;
            removed_meta_bytes = removed_meta_bytes
                .saturating_add(cow_meta_entry_bytes(key, &logical));
        }
        for (_, encoded) in &meta_entries {
            self.retire_meta_overflow(encoded)?;
        }
        let mut removed_xb = 0u64;
        for (key, raw) in &xattr_entries {
            let val = CowXattrVal::decode(raw)?;
            let Some(nul) = key.iter().position(|b| *b == 0) else {
                return Err(invalid_meta("invalid COW xattr key"));
            };
            let name = &key[nul + 1..];
            if !valid_meta_xattr_name(name) {
                return Err(invalid_meta("invalid COW xattr key"));
            }
            removed_xb = removed_xb.saturating_add(old_entry_bytes(
                match &val {
                    CowXattrVal::Masked => XattrState::Masked,
                    _ => XattrState::Present(name.len() + val.value_len() + 8),
                },
                name,
            ) as u64);
            if let CowXattrVal::Blob {
                first,
                len,
                contiguous,
                shared,
                ..
            } = val
            {
                self.retire_blob_chain(first, len, contiguous, shared)?;
            }
        }
        let xattr_keys: Vec<Vec<u8>> = xattr_entries.iter().map(|(k, _)| k.clone()).collect();
        let meta_keys: Vec<Vec<u8>> = meta_entries.iter().map(|(k, _)| k.clone()).collect();
        self.remove_keys_batch(CowTree::Xattr, xattr_keys)?;
        self.remove_keys_batch(CowTree::Meta, meta_keys)?;
        self.header.live_paths = self
            .header
            .live_paths
            .saturating_sub(meta_entries.len() as u32);
        self.header.meta_bytes = self
            .header
            .meta_bytes
            .saturating_sub(removed_meta_bytes);
        self.header.xattr_bytes = self
            .header
            .xattr_bytes
            .saturating_sub(removed_xb);
        if self.header.live_paths == 0 && self.header.meta_bytes != 0 {
            self.header.meta_bytes = 0;
        }
        self.persist_header()
    }

    fn collect_meta_path_tree(
        &self,
        rel: &[u8],
        out: &mut Vec<(Vec<u8>, Vec<u8>)>,
    ) -> io::Result<()> {
        if let Some(raw) = self.lookup_raw(CowTree::Meta, rel)? {
            out.push((rel.to_vec(), raw));
        }
        let mut child = rel.to_vec();
        child.push(b'/');
        let upper = prefix_upper(&child);
        self.collect_range(CowTree::Meta, Some(&child), upper.as_deref(), out)
    }

    fn collect_xattr_path_tree(
        &self,
        rel: &[u8],
        out: &mut Vec<(Vec<u8>, Vec<u8>)>,
    ) -> io::Result<()> {
        let (lo, hi) = xattr_range_bounds(rel);
        self.collect_range(CowTree::Xattr, Some(&lo), Some(&hi), out)?;
        let mut child = rel.to_vec();
        child.push(b'/');
        let upper = prefix_upper(&child);
        self.collect_range(CowTree::Xattr, Some(&child), upper.as_deref(), out)
    }

    pub(super) fn rename_prefix(&mut self, old_rel: &[u8], new_rel: &[u8]) -> io::Result<()> {
        self.with_internal_tx(|s| s.rename_prefix_inner(old_rel, new_rel))
    }

    fn rename_prefix_inner(&mut self, old_rel: &[u8], new_rel: &[u8]) -> io::Result<()> {
        self.check_commit_health()?;
        if !valid_meta_path(old_rel)
            || !valid_meta_path(new_rel)
            || old_rel.is_empty()
            || new_rel.is_empty()
        {
            return Err(einval());
        }
        if old_rel == new_rel {
            return Ok(());
        }
        self.path_cache.borrow_mut().clear();
        let old_child = {
            let mut p = old_rel.to_vec();
            p.push(b'/');
            p
        };
        let new_child = {
            let mut p = new_rel.to_vec();
            p.push(b'/');
            p
        };
        if new_rel.starts_with(&old_child) || old_rel.starts_with(&new_child) {
            return Err(einval());
        }
        let mut meta_old = Vec::new();
        self.collect_meta_path_tree(old_rel, &mut meta_old)?;
        let mut xattr_old = Vec::new();
        self.collect_xattr_path_tree(old_rel, &mut xattr_old)?;
        if meta_old.is_empty() && xattr_old.is_empty() {
            return Ok(());
        }
        let mut meta_new = Vec::with_capacity(meta_old.len());
        for (key, raw) in &meta_old {
            let mut nk = Vec::with_capacity(new_rel.len() + key.len() - old_rel.len());
            nk.extend_from_slice(new_rel);
            nk.extend_from_slice(&key[old_rel.len()..]);
            if nk.len() > MAX_PATH_LEN {
                return Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG));
            }
            if !valid_meta_path(&nk) {
                return Err(einval());
            }
            meta_new.push((nk, raw.clone()));
        }
        let mut xattr_new = Vec::with_capacity(xattr_old.len());
        for (key, raw) in &xattr_old {
            let Some(nul) = key.iter().position(|b| *b == 0) else {
                return Err(invalid_meta("invalid COW xattr key"));
            };
            let path = &key[..nul];
            let name = &key[nul + 1..];
            if !valid_meta_xattr_name(name) {
                return Err(invalid_meta("invalid COW xattr key"));
            }
            let mut npath = Vec::with_capacity(new_rel.len() + path.len() - old_rel.len());
            npath.extend_from_slice(new_rel);
            npath.extend_from_slice(&path[old_rel.len()..]);
            if npath.len() > MAX_PATH_LEN {
                return Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG));
            }
            if !valid_meta_path(&npath) {
                return Err(einval());
            }
            let nk = xattr_tree_key(&npath, name);
            xattr_new.push((nk, raw.clone()));
        }
        if !meta_new.is_empty() {
            let new_keys: CowSet<&[u8]> = meta_new.iter().map(|(k, _)| k.as_slice()).collect();
            let mut existing = Vec::new();
            self.collect_meta_path_tree(&new_rel, &mut existing)?;
            for (k, _) in existing {
                if new_keys.contains(k.as_slice()) {
                    return Err(io::Error::from_raw_os_error(libc::EEXIST));
                }
            }
        }
        if !xattr_new.is_empty() {
            let new_keys: CowSet<&[u8]> = xattr_new.iter().map(|(k, _)| k.as_slice()).collect();
            let mut existing = Vec::new();
            self.collect_xattr_path_tree(&new_rel, &mut existing)?;
            for (k, _) in existing {
                if new_keys.contains(k.as_slice()) {
                    return Err(io::Error::from_raw_os_error(libc::EEXIST));
                }
            }
        }
        let mut old_total = 0u64;
        for (k, encoded) in &meta_old {
            let logical = self.decode_meta_leaf_value(encoded)?;
            old_total = old_total.saturating_add(cow_meta_entry_bytes(k, &logical));
        }
        let mut new_total = 0u64;
        for (k, encoded) in &meta_new {
            let logical = self.decode_meta_leaf_value(encoded)?;
            new_total = new_total.saturating_add(cow_meta_entry_bytes(k, &logical));
        }
        let new_meta_bytes = self
            .header
            .meta_bytes
            .saturating_sub(old_total)
            .saturating_add(new_total);
        if !cow_snapshot_within(new_meta_bytes, self.header.xattr_bytes) {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        // Insert the new references before dropping the old ones so the shared
        // immutable blob extents stay reachable throughout.
        self.insert_entries_batch(CowTree::Xattr, xattr_new)?;
        self.insert_entries_batch(CowTree::Meta, meta_new)?;
        self.remove_keys_batch(
            CowTree::Xattr,
            xattr_old.iter().map(|(k, _)| k.clone()).collect(),
        )?;
        self.remove_keys_batch(
            CowTree::Meta,
            meta_old.iter().map(|(k, _)| k.clone()).collect(),
        )?;
        self.header.meta_bytes = new_meta_bytes;
        self.persist_header()
    }

    #[cfg(test)]
    pub(super) fn visible_entries_with_prefix(
        &mut self,
        rel: &[u8],
    ) -> io::Result<Vec<(Vec<u8>, Override)>> {
        self.check_commit_health()?;
        let (prefix_lo, prefix_hi) = meta_range_bounds(rel);
        let mut entries = Vec::new();
        self.collect_range(CowTree::Meta, Some(rel), prefix_hi.as_deref(), &mut entries)?;
        let mut out = Vec::new();
        if !valid_meta_path(rel) {
            return Err(einval());
        }
        for (key, _) in entries {
            if key.as_slice() == rel || key.starts_with(&prefix_lo) {
                if !valid_meta_path(&key) {
                    return Err(invalid_meta("invalid COW metadata path key"));
                }
                if let Some(ov) = self.get_override(&key)? {
                    out.push((key, ov));
                }
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    #[cfg(test)]
    pub(super) fn visible_count(&self) -> io::Result<usize> {
        self.check_commit_health()?;
        Ok(self.header.live_paths as usize)
    }

    fn bulk_build_tree(
        &mut self,
        tree: CowTree,
        mut entries: Vec<(Vec<u8>, Vec<u8>)>,
    ) -> io::Result<Option<u32>> {
        if entries.is_empty() {
            return Ok(None);
        }
        if !entries.windows(2).all(|pair| pair[0].0 < pair[1].0) {
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            for pair in entries.windows(2) {
                if pair[0].0 >= pair[1].0 {
                    return Err(invalid_meta("duplicate key in COW bulk load"));
                }
            }
        }
        let mut children: Vec<(Vec<u8>, u32)> = Vec::new();
        let mut group: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut bytes = COW_PAGE_HDR;
        for entry in entries {
            if entry.0.len() > MAX_PATH_LEN + MAX_XATTR_NAME + 1
                || entry.1.len() > u16::MAX as usize
            {
                return Err(invalid_meta("COW leaf entry too large"));
            }
            let entry_len = 4 + entry.0.len() + 4 + entry.1.len();
            if entry_len + COW_PAGE_HDR > COW_PAGE_SIZE {
                return Err(invalid_meta("COW entry does not fit a page"));
            }
            if !group.is_empty()
                && (bytes + entry_len > COW_PAGE_SIZE || group.len() >= u16::MAX as usize)
            {
                let first = group[0].0.clone();
                let leaf = CowPage::Leaf {
                    tree,
                    entries: std::mem::take(&mut group),
                };
                let id = self.write_new_page(leaf)?;
                children.push((first, id));
                bytes = COW_PAGE_HDR;
            }
            bytes += entry_len;
            group.push(entry);
        }
        if !group.is_empty() {
            let first = group[0].0.clone();
            let leaf = CowPage::Leaf {
                tree,
                entries: group,
            };
            let id = self.write_new_page(leaf)?;
            children.push((first, id));
        }
        while children.len() > 1 {
            children = self.chunk_internal_children(tree, children)?;
        }
        Ok(Some(children[0].1))
    }

    #[cfg(test)]
    fn bulk_load_tree(
        &mut self,
        tree: CowTree,
        entries: Vec<(Vec<u8>, Vec<u8>)>,
    ) -> io::Result<()> {
        let root = self.bulk_build_tree(tree, entries)?;
        self.set_root_id(tree, root.unwrap_or(COW_ROOT_NONE));
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn bulk_load_meta_for_test(
        &mut self,
        mut entries: Vec<(Vec<u8>, MetaFields)>,
    ) -> io::Result<()> {
        let encoded: Vec<(Vec<u8>, Vec<u8>)> = entries
            .drain(..)
            .map(|(k, f)| {
                let mut raw = Vec::new();
                encode_meta_fields(&mut raw, &f);
                (k, raw)
            })
            .collect();
        self.header.live_paths = encoded.len() as u32;
        self.header.meta_bytes = encoded
            .iter()
            .map(|(k, raw)| cow_meta_entry_bytes(k, raw))
            .fold(0u64, |a, b| a.saturating_add(b));
        let mut leaf_entries = Vec::with_capacity(encoded.len());
        for (k, raw) in encoded {
            let encoded_val = self.encode_meta_leaf_value(&k, &raw)?;
            leaf_entries.push((k, encoded_val));
        }
        self.bulk_load_tree(CowTree::Meta, leaf_entries)?;
        self.path_cache.borrow_mut().clear();
        self.persist_header()
    }

    fn collect_all_owned_current(
        &self,
        tree: CowTree,
    ) -> io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let root = self.root_id(tree);
        if root == COW_ROOT_NONE {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        let mut stack = vec![root];
        let mut seen = CowSet::default();
        while let Some(id) = stack.pop() {
            if id >= self.header.next_page || !seen.insert(id) {
                return Err(invalid_meta("COW tree page out of range or cyclic"));
            }
            let dirty_hit = self.dirty.borrow().get(&id).cloned();
            let raw_hit = if dirty_hit.is_none() {
                self.raw_cache.borrow().get(id)
            } else {
                None
            };
            let cache_hit = if dirty_hit.is_none() && raw_hit.is_none() {
                self.cache.borrow().get(id)
            } else {
                None
            };
            let page = if let Some(p) = dirty_hit {
                (*p).clone()
            } else if let Some(raw) = raw_hit {
                CowIoStats::add(&self.stats.raw_cache_hits, 1);
                decode_cow_page(&raw)?
            } else if let Some(p) = cache_hit {
                CowIoStats::add(&self.stats.cache_hits, 1);
                (*p).clone()
            } else {
                let off = self.write_offset(id)?;
                let mut buf = vec![0u8; COW_PAGE_SIZE];
                cow_read_at(&self.file, off, &mut buf)?;
                CowIoStats::add(&self.stats.remote_reads, 1);
                CowIoStats::add(&self.stats.remote_read_bytes, COW_PAGE_SIZE as u64);
                let page = decode_cow_page(&buf)?;
                self.raw_cache.borrow_mut().insert(id, Arc::new(buf));
                page
            };
            match page {
                CowPage::Leaf { tree: pt, entries } => {
                    if pt != tree {
                        return Err(invalid_meta("COW tree kind mismatch"));
                    }
                    out.extend(entries);
                }
                CowPage::Internal { tree: pt, children } => {
                    if pt != tree {
                        return Err(invalid_meta("COW tree kind mismatch"));
                    }
                    for (_, child) in children.into_iter().rev() {
                        stack.push(child);
                    }
                }
            }
        }
        Ok(out)
    }

    pub(super) fn compact(&mut self) -> io::Result<()> {
        self.check_commit_health()?;
        if self.tx.is_some() {
            return Err(invalid_meta("COW metadata compaction inside transaction"));
        }
        #[cfg(test)]
        if self.fail_compaction {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "injected COW compaction failure",
            ));
        }
        self.poll_done()?;
        self.wait_inflight()?;
        let meta_leaf_entries = self.collect_all_owned_current(CowTree::Meta)?;
        let mut meta_entries = Vec::with_capacity(meta_leaf_entries.len());
        for (k, encoded) in meta_leaf_entries {
            meta_entries.push((k, self.decode_meta_leaf_value(&encoded)?));
        }
        let xattr_entries = self.collect_all_owned_current(CowTree::Xattr)?;
        let mut xattr_bytes = 0u64;
        for (key, raw) in &xattr_entries {
            let Some(nul) = key.iter().position(|b| *b == 0) else {
                return Err(invalid_meta("COW xattr key missing separator"));
            };
            let name = &key[nul + 1..];
            if !valid_meta_xattr_name(name) {
                return Err(invalid_meta("invalid COW xattr key"));
            }
            let val = CowXattrVal::decode(raw)?;
            let state = match &val {
                CowXattrVal::Masked => XattrState::Masked,
                _ => XattrState::Present(name.len() + val.value_len() + 8),
            };
            xattr_bytes = xattr_bytes
                .checked_add(old_entry_bytes(state, name) as u64)
                .ok_or_else(|| invalid_meta("COW xattr accounting overflow"))?;
        }
        let meta_bytes: u64 = meta_entries
            .iter()
            .map(|(k, raw)| cow_meta_entry_bytes(k, raw))
            .fold(0u64, |a, b| a.saturating_add(b));
        if meta_entries.len() > MAX_META_ENTRIES
            || xattr_bytes > MAX_XATTR_BYTES as u64
            || !cow_snapshot_within(meta_bytes, xattr_bytes)
        {
            return Err(invalid_meta("COW metadata limits exceeded"));
        }
        let _ = match unlink_at(&self.upper, META_TMP_NAME, 0) {
            Err(e) if !err_is(&e, libc::ENOENT) => return Err(e),
            _ => {}
        };
        let tmp = open_in_root(
            &self.upper,
            META_TMP_NAME,
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW,
            Some(0o660),
        )?;
        let build: io::Result<CowMetaStore> = (|| {
            let mut new_store = Self::from_open_file(tmp, self.upper.try_clone()?)?;
            let mut new_xattr = Vec::with_capacity(xattr_entries.len());
            let mut blob_map: CowMap<u32, CowXattrVal> = CowMap::default();
            for (key, raw) in xattr_entries {
                let val = CowXattrVal::decode(&raw)?;
                let new_raw = match val {
                    CowXattrVal::Inline(v) => CowXattrVal::Inline(v).encode(),
                    CowXattrVal::Masked => CowXattrVal::Masked.encode(),
                    CowXattrVal::Blob {
                        first,
                        len,
                        crc,
                        contiguous,
                        shared,
                    } => {
                        if let Some(existing) = blob_map.get(&first) {
                            existing.encode()
                        } else {
                            let data = self.read_blob_value(first, len, crc, contiguous)?;
                            let mut value = new_store.write_xattr_value(&data)?;
                            if let CowXattrVal::Blob { shared: target, .. } = &mut value {
                                *target = shared;
                            }
                            let encoded = value.encode();
                            blob_map.insert(first, value);
                            encoded
                        }
                    }
                };
                new_xattr.push((key, new_raw));
            }
            let live_paths = meta_entries.len() as u32;
            let mut new_meta = Vec::with_capacity(meta_entries.len());
            for (k, raw) in meta_entries {
                let encoded_val = new_store.encode_meta_leaf_value(&k, &raw)?;
                new_meta.push((k, encoded_val));
            }
            let root_meta = new_store.bulk_build_tree(CowTree::Meta, new_meta)?;
            let root_xattr = new_store.bulk_build_tree(CowTree::Xattr, new_xattr)?;
            new_store.header.root_meta = root_meta.unwrap_or(COW_ROOT_NONE);
            new_store.header.root_xattr = root_xattr.unwrap_or(COW_ROOT_NONE);
            new_store.header.live_paths = live_paths;
            new_store.header.xattr_bytes = xattr_bytes;
            new_store.header.meta_bytes = meta_bytes;
            new_store.header.flags = self.header.flags;
            new_store.header_dirty = true;
            new_store.commit_pending(true)?;
            new_store.file.sync_data()?;
            Ok(new_store)
        })();
        let mut new_store = match build {
            Ok(s) => s,
            Err(e) => {
                let _ = unlink_at(&self.upper, META_TMP_NAME, 0);
                return Err(e);
            }
        };
        // Publish the compacted inode atomically, then pivot the live store.
        // Any holder of the old inode keeps a consistent old snapshot.
        if let Err(e) = rename_at(&self.upper, META_TMP_NAME, META_NAME, 0) {
            let _ = unlink_at(&self.upper, META_TMP_NAME, 0);
            return Err(e);
        }
        // The rename already took effect. Keep using the new inode even
        // when fsync fails, and poison this activation on a directory error.
        new_store.publication_pending = self.publication_pending;
        #[cfg(test)]
        {
            new_store.fail_compaction = self.fail_compaction;
        }
        new_store.closed = false;
        let old_self = std::mem::replace(self, new_store);
        // Suppress old_self Drop flush; it points at the unlinked inode.
        let mut old_self = old_self;
        old_self.closed = true;
        drop(old_self);
        if let Err(e) = self.upper.sync_all() {
            self.record_sync_error(&e);
            return Err(e);
        }
        self.clear_guard_if_durable()
    }

}

impl Drop for CowMetaStore {
    fn drop(&mut self) {
        if self.tx.is_some() {
            self.rollback_tx();
        }
        if !self.closed && self.has_pending_work() {
            if let Err(e) = self.commit_pending(true) {
                error!("overlay metadata sync on drop failed: {e}");
            }
            self.closed = true;
        }
    }
}

#[cfg(test)]
#[path = "sandswapfs_cow_tests.rs"]
mod tests;
