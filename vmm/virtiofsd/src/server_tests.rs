use super::*;
use std::fs;

const VOL_ALIAS: &str = "gen0";
const NEXT_ALIAS: &str = "gen1";

/// Unique temp directory for allow-list entries (FilterList::init does
/// real openat/statx on each entry, so the tests need real dirs).
fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir()
        .join(format!("sandswap-virtiofsd-test-{}-{}", std::process::id(), name));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn cstr(bytes: &[u8]) -> CString {
    CString::new(bytes).unwrap()
}

#[test]
fn switch_hides_both_exports_on_revoke_error_or_timeout() {
    struct Revoke(Option<Arc<AtomicBool>>);
    impl FileSystem for Revoke {
        type Inode = u64;
        type Handle = u64;
        type DirIter = crate::sandswapfs::VecDirIter;

        fn revoke_agent_state(&self) -> std::io::Result<()> {
            if let Some(cancel) = &self.0 {
                cancel.store(true, Ordering::Relaxed);
                Ok(())
            } else {
                Err(std::io::Error::from_raw_os_error(libc::EIO))
            }
        }
    }

    let dir = temp_dir("revoke-failure");
    let paths = [dir.to_string_lossy().into_owned()];
    for timeout in [false, true] {
        let cancel = Arc::new(AtomicBool::new(false));
        let fs = Revoke(timeout.then(|| cancel.clone()));
        let server = Server::new(fs, &paths, Some(VOL_ALIAS)).unwrap();
        assert!(server
            .update_filter_cancellable(&paths, Some(NEXT_ALIAS), Some(&cancel))
            .is_err());
        let filter = server.root_filter.lock().unwrap();
        assert_eq!(filter.entry_count(), 0);
        assert_eq!(filter.get_root_dirents().len(), 2);
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn root_synthetic_stat_hides_host_metadata() {
    // The share root must not expose aggregate tenant state. Pin the
    // fixed fields: a directory with nlink=2 and zeroed timestamps/owner.
    let st = root_synthetic_stat();
    assert_eq!(st.st_ino, ROOT_ID);
    assert_eq!(st.st_mode & libc::S_IFMT, libc::S_IFDIR);
    assert_eq!(st.st_mode & 0o777, 0o755);
    assert_eq!(st.st_nlink, 2);
    assert_eq!(st.st_uid, 0);
    assert_eq!(st.st_gid, 0);
    assert_eq!(st.st_size, 0);
    assert_eq!(st.st_blksize, 4096);
    assert_eq!(st.st_atime, 0);
    assert_eq!(st.st_mtime, 0);
    assert_eq!(st.st_ctime, 0);
}

#[test]
fn test_filter_empty_whitelist_hides_all() {
    // An empty allow-list is an ACTIVE filter that hides every root
    // entry — the fail-closed boot/detach state, and the ONLY empty
    // state (the former inactive/None mode was removed; there is no
    // unfiltered configuration).
    let filter = FilterList::new(1, &[], None).unwrap();
    assert!(matches!(filter.root_lookup(&cstr(b"agent-a")), RootLookup::Denied));
    assert!(matches!(filter.root_lookup(&cstr(b"anything")), RootLookup::Denied));
    // The synthesized dot dirents of the root listing are served by
    // mock readdir, not lookup; a lookup for them is denied like any
    // other non-whitelisted name.
    assert!(matches!(filter.root_lookup(&cstr(b".")), RootLookup::Denied));
    // Root enumeration still works: only "." and "..".
    assert_eq!(filter.get_root_dirents().len(), 2);
}

// regression pin (device boundary): an allow-list entry with a `..` component
// is refused with a named error instead of being resolved by the openat
// below (O_NOFOLLOW stops only the final component, so `..` escaped the
// share and the guest got an export of the escaped directory). RED with
// the refusal removed: FilterList::new accepts the entry and exposes
// `outside` under its basename.
#[test]
fn test_filter_rejects_parent_component_entry() {
    let dir_a = temp_dir("dotdot-a");
    let outside_base = temp_dir("dotdot-outside");
    let escape = format!(
        "{}/../{}",
        dir_a.to_str().unwrap(),
        outside_base.file_name().unwrap().to_str().unwrap()
    );

    let res = FilterList::new(1, &[escape.clone()], Some(VOL_ALIAS));
    match res {
        Err(Error::InvalidFilter(e)) => {
            assert!(
                format!("{e}").contains(".."),
                "refusal must NAME the '..' component: {}",
                e
            );
        }
        Ok(_) => panic!("'..' entry {:?} must be refused by the filter", escape),
        Err(other) => panic!("expected a named InvalidFilter refusal, got {:?}", other),
    }

    // Control: the same real directory without the `..` component is a
    // legal entry (the refusal is about the escape, not the path shape).
    let filter = FilterList::new(1, &[dir_a.to_str().unwrap().to_owned()], Some(VOL_ALIAS)).unwrap();
    assert!(matches!(
        filter.root_lookup(&cstr(VOL_ALIAS.as_bytes())),
        RootLookup::Allowed(_)
    ));

    fs::remove_dir_all(&dir_a).unwrap();
    fs::remove_dir_all(&outside_base).unwrap();
}

#[test]
fn test_filter_whitelist_and_deny() {
    let dir_a = temp_dir("whitelist-a");
    let dir_b = temp_dir("whitelist-b");
    let a_name = dir_a.file_name().unwrap().to_str().unwrap().to_owned();
    let b_name = dir_b.file_name().unwrap().to_str().unwrap().to_owned();

    let filter =
        FilterList::new(1, &[dir_a.to_str().unwrap().to_owned()], Some(VOL_ALIAS)).unwrap();

    // The ALIAS resolves to the host path...
    match filter.root_lookup(&cstr(VOL_ALIAS.as_bytes())) {
        RootLookup::Allowed((path, _, _)) => assert_eq!(path, dir_a.to_str().unwrap()),
        other => panic!("expected Allowed, got {:?}", other),
    }
    // ...anything else is denied indistinguishably from non-existent:
    // siblings, dot entries, multi-component names — AND the real
    // basename of the active directory itself (the name is a secret the
    // guest must never be able to spell).
    assert!(matches!(filter.root_lookup(&cstr(a_name.as_bytes())), RootLookup::Denied));
    assert!(matches!(filter.root_lookup(&cstr(b_name.as_bytes())), RootLookup::Denied));
    assert!(matches!(filter.root_lookup(&cstr(b"..")), RootLookup::Denied));
    assert!(matches!(filter.root_lookup(&cstr(b"agent-a/inner")), RootLookup::Denied));

    // Root readdir only carries "." / ".." plus the alias — never the
    // real name.
    let names: Vec<&str> = filter
        .get_root_dirents()
        .iter()
        .map(|d| d.name.as_str())
        .collect();
    assert_eq!(names, vec![".", "..", VOL_ALIAS]);

    fs::remove_dir_all(&dir_a).unwrap();
    fs::remove_dir_all(&dir_b).unwrap();
}

#[test]
fn test_filter_update_swaps_and_clears() {
    let dir_a = temp_dir("swap-a");
    let dir_b = temp_dir("swap-b");
    let a_name = dir_a.file_name().unwrap().to_str().unwrap().to_owned();
    let b_name = dir_b.file_name().unwrap().to_str().unwrap().to_owned();

    let mut filter =
        FilterList::new(1, &[dir_a.to_str().unwrap().to_owned()], Some(VOL_ALIAS)).unwrap();
    assert!(matches!(filter.root_lookup(&cstr(VOL_ALIAS.as_bytes())), RootLookup::Allowed(..)));
    assert!(matches!(
        filter.root_lookup(&cstr(a_name.as_bytes())),
        RootLookup::Denied
    ));

    // Agent switch: whitelist moves a → b; the ALIAS follows (the guest
    // gets a fresh alias across switches), the real names stay denied.
    filter.update(&[dir_b.to_str().unwrap().to_owned()], Some(NEXT_ALIAS), None).unwrap();
    assert!(matches!(filter.root_lookup(&cstr(VOL_ALIAS.as_bytes())), RootLookup::Denied));
    match filter.root_lookup(&cstr(NEXT_ALIAS.as_bytes())) {
        RootLookup::Allowed((path, _, _)) => assert_eq!(path, dir_b.to_str().unwrap()),
        other => panic!("expected Allowed after swap, got {:?}", other),
    }
    assert!(matches!(filter.root_lookup(&cstr(a_name.as_bytes())), RootLookup::Denied));
    assert!(matches!(filter.root_lookup(&cstr(b_name.as_bytes())), RootLookup::Denied));

    // Detach: the empty list hides everything again — and it is the only
    // empty state (there is no unfiltered mode to fall back to).
    filter.update(&[], None, None).unwrap();
    assert!(matches!(filter.root_lookup(&cstr(VOL_ALIAS.as_bytes())), RootLookup::Denied));

    fs::remove_dir_all(&dir_a).unwrap();
    fs::remove_dir_all(&dir_b).unwrap();
}

#[test]
fn test_filter_update_failure_is_atomic() {
    let dir_a = temp_dir("atomic-a");
    let _a_name = dir_a.file_name().unwrap().to_str().unwrap().to_owned();
    let missing = std::env::temp_dir().join("sandswap-virtiofsd-test-definitely-missing");

    let mut filter =
        FilterList::new(1, &[dir_a.to_str().unwrap().to_owned()], Some(VOL_ALIAS)).unwrap();

    // A whitelist containing a directory that cannot be opened must be
    // rejected AND leave the previous whitelist fully in place — never
    // a half-updated mix.
    assert!(filter
        .update(
            &[missing.to_str().unwrap().to_owned()],
            Some(NEXT_ALIAS),
            None,
        )
        .is_err());
    assert!(matches!(filter.root_lookup(&cstr(VOL_ALIAS.as_bytes())), RootLookup::Allowed(..)));
    // The root listing still shows the old (single, aliased) entry.
    assert_eq!(filter.get_root_dirents().len(), 3); // ".", "..", vol

    fs::remove_dir_all(&dir_a).unwrap();
}

#[test]
fn test_filter_update_cancelled_keeps_previous() {
    // The control plane's bounded set-fs wait expired while the filter
    // build was stalled: the swap must be dropped (the caller already
    // reported "not attached"), and the previous export stays fully in
    // place.
    let dir_a = temp_dir("cancel-a");
    let dir_b = temp_dir("cancel-b");
    let mut filter =
        FilterList::new(1, &[dir_a.to_str().unwrap().to_owned()], Some(VOL_ALIAS)).unwrap();

    let cancel = AtomicBool::new(true);
    assert!(filter
        .update(&[dir_b.to_str().unwrap().to_owned()], Some(NEXT_ALIAS), Some(&cancel))
        .is_err());
    match filter.root_lookup(&cstr(VOL_ALIAS.as_bytes())) {
        RootLookup::Allowed((path, _, _)) => assert_eq!(path, dir_a.to_str().unwrap()),
        other => panic!("cancelled update changed the filter: {:?}", other),
    }

    fs::remove_dir_all(&dir_a).unwrap();
    fs::remove_dir_all(&dir_b).unwrap();
}

#[test]
fn test_filter_non_utf8_name_is_denied_not_panic() {
    // Regression: a non-UTF-8 file name at the root used to hit
    // `to_str().unwrap()` and take down the VMM (with the filter lock
    // poisoned for every later request). It must be denied instead.
    let dir_a = temp_dir("nonutf8");
    let filter =
        FilterList::new(1, &[dir_a.to_str().unwrap().to_owned()], Some(VOL_ALIAS)).unwrap();

    assert!(matches!(
        filter.root_lookup(&cstr(b"\xff\xfe invalid-utf8")),
        RootLookup::Denied
    ));

    fs::remove_dir_all(&dir_a).unwrap();
}

#[test]
fn test_filter_one_alias_names_exactly_one_export() {
    // The alias is a per-generation capability name for ONE export: a
    // multi-entry list could not be addressed by a single mount alias
    // and is refused. The same host dir listed twice dedups to one
    // entry, so one alias still names exactly one directory.
    let parent1 = temp_dir("collide-p1");
    let parent2 = temp_dir("collide-p2");
    let dir1 = parent1.join("agent");
    let dir2 = parent2.join("agent");
    fs::create_dir_all(&dir1).unwrap();
    fs::create_dir_all(&dir2).unwrap();

    let res = FilterList::new(
        1,
        &[
            dir1.to_str().unwrap().to_owned(),
            dir2.to_str().unwrap().to_owned(),
        ],
        Some(VOL_ALIAS),
    );
    assert!(res.is_err(), "a multi-entry export must be refused");

    let filter2 = FilterList::new(
        1,
        &[
            dir1.to_str().unwrap().to_owned(),
            dir1.to_str().unwrap().to_owned(),
        ],
        Some(VOL_ALIAS),
    )
    .unwrap();
    assert_eq!(filter2.get_root_dirents().len(), 3); // ".", "..", alias
    match filter2.root_lookup(&cstr(VOL_ALIAS.as_bytes())) {
        RootLookup::Allowed((path, _, _)) => assert_eq!(path, dir1.to_str().unwrap()),
        other => panic!("expected Allowed, got {:?}", other),
    }

    fs::remove_dir_all(&parent1).unwrap();
    fs::remove_dir_all(&parent2).unwrap();
}

#[test]
fn test_get_basename_from_path() {
    assert_eq!(get_basename_from_path("/vol/agent-a"), Some("agent-a"));
    // Trailing slash is normalized away.
    assert_eq!(get_basename_from_path("/vol/agent-a/"), Some("agent-a"));
    assert_eq!(get_basename_from_path("agent-a"), Some("agent-a"));
    // No file_name component: dropped at init time (warn + skip), never
    // exported as a whitelist key.
    assert_eq!(get_basename_from_path("/"), None);
    assert_eq!(get_basename_from_path(".."), None);
}

/// the allow-list is a NAMESPACE control at the share root, not just a
/// visibility filter. These tests drive the REAL dispatch (`handle_message`,
/// the same entry the production device calls from
/// `virtio-devices/src/fs.rs`) with hand-built FUSE requests whose parent is
/// the share root, over a real `PassthroughFs` rooted at a temp directory —
/// so the assertions are about bytes on disk, not about a helper's opinion.
mod root_gate_tests {
    use super::*;
    use crate::fs_cache_req_handler::FsCacheReqHandler;
    use crate::passthrough::{Config as PtConfig, PassthroughFs};
    use std::fs;
    use std::io;
    use std::os::raw::c_int as RawFd;
    use virtio_queue::mock::MockSplitQueue;
    use virtio_queue::Descriptor;
    use vm_memory::bitmap::AtomicBitmap;
    use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

    /// Same shape as the parent module's helper (each test module owns its
    /// fixture namespace).
    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sandswap-virtiofsd-rootgate-{}-{}",
            std::process::id(),
            name
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    const VIRTQ_DESC_F_NEXT: u16 = 1;
    const VIRTQ_DESC_F_WRITE: u16 = 2;
    const REQ_ADDR: u64 = 0x1000;
    const RESP_ADDR: u64 = 0x8000;
    const RESP_LEN: u32 = 4096;

    /// The root gate never reaches the DAX path; a no-op cache handler keeps
    /// the harness honest about what is exercised.
    struct NoDax;
    impl FsCacheReqHandler for NoDax {
        fn map(&mut self, _: u64, _: u64, _: u64, _: u64, _: RawFd) -> io::Result<()> {
            Ok(())
        }
        fn unmap(&mut self, _: Vec<crate::fuse::RemovemappingOne>) -> io::Result<()> {
            Ok(())
        }
    }

    struct Harness {
        mem: GuestMemoryMmap<AtomicBitmap>,
        server: Server<PassthroughFs>,
    }

    impl Harness {
        fn new(root: &std::path::Path, allowed: &[&str]) -> Self {
            let fs = PassthroughFs::new(PtConfig {
                root_dir: root.to_string_lossy().into_owned(),
                ..Default::default()
            })
            .expect("PassthroughFs::new");
            fs.open_root_node().expect("open_root_node");
            let dirs: Vec<String> = allowed.iter().map(|s| s.to_string()).collect();
            let alias = if dirs.is_empty() { None } else { Some(VOL_ALIAS) };
            let server = Server::new(fs, &dirs, alias)
                .expect("Server::new (allow-list init)");
            Harness {
                mem: GuestMemoryMmap::<AtomicBitmap>::from_ranges(&[(GuestAddress(0), 0x1_0000)])
                    .unwrap(),
                server,
            }
        }

        /// send one FUSE request whose descriptor chain carries NO
        /// writable region at all (a hostile guest kernel can post any chain)
        /// and report whether the dispatch survived without unwinding. The
        /// reply itself cannot be written where the guest left no room, so
        /// the pin is "no panic", not a particular errno — a panic here is
        /// what took down the server thread and the VMM with it.
        fn call_without_writable_region(
            &self,
            opcode: Opcode,
            nodeid: u64,
            payload: &[u8],
        ) -> bool {
            let mut req = Vec::new();
            let hdr = InHeader {
                len: (std::mem::size_of::<InHeader>() + payload.len()) as u32,
                opcode: opcode as u32,
                unique: 42,
                nodeid,
                uid: 0,
                gid: 0,
                pid: 1,
                total_extlen: 0,
                padding: 0,
            };
            req.extend_from_slice(hdr.as_slice());
            req.extend_from_slice(payload);
            self.mem
                .write_slice(&req, GuestAddress(REQ_ADDR))
                .expect("write request");

            let queue = MockSplitQueue::new(&self.mem, 16);
            let chain = queue
                .build_desc_chain(&[Descriptor::new(REQ_ADDR, req.len() as u32, 0, 0)])
                .expect("build_desc_chain");
            let reader = Reader::new(&self.mem, chain.clone()).expect("Reader::new");
            let writer = Writer::new(&self.mem, chain).expect("Writer::new");

            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut reduction = BucketReduction::Success;
                let mut token = TokenType::Ops;
                // The write of the error reply itself fails on a zero-length
                // region (WriteZero), which handle_message reports as Err —
                // expected and irrelevant; the pin is that it RETURNS.
                let _ = self.server.handle_message(
                    reader,
                    writer,
                    None::<&mut NoDax>,
                    &mut None,
                    &mut reduction,
                    &mut token,
                );
            }))
            .is_ok()
        }

        /// Send one FUSE request with the given parent inode and payload;
        /// return (error, reply body) where the body starts after OutHeader.
        fn call(&self, opcode: Opcode, nodeid: u64, payload: &[u8]) -> (i32, Vec<u8>) {
            let mut req = Vec::new();
            let hdr = InHeader {
                len: (std::mem::size_of::<InHeader>() + payload.len()) as u32,
                opcode: opcode as u32,
                unique: 42,
                nodeid,
                uid: 0,
                gid: 0,
                pid: 1,
                total_extlen: 0,
                padding: 0,
            };
            req.extend_from_slice(hdr.as_slice());
            req.extend_from_slice(payload);
            self.mem
                .write_slice(&req, GuestAddress(REQ_ADDR))
                .expect("write request");
            self.mem
                .write_slice(&vec![0u8; RESP_LEN as usize], GuestAddress(RESP_ADDR))
                .expect("clear reply");

            let queue = MockSplitQueue::new(&self.mem, 16);
            let chain = queue
                .build_desc_chain(&[
                    Descriptor::new(REQ_ADDR, req.len() as u32, VIRTQ_DESC_F_NEXT, 1),
                    Descriptor::new(RESP_ADDR, RESP_LEN, VIRTQ_DESC_F_WRITE, 0),
                ])
                .expect("build_desc_chain");
            let reader = Reader::new(&self.mem, chain.clone()).expect("Reader::new");
            let writer = Writer::new(&self.mem, chain).expect("Writer::new");

            let mut reduction = BucketReduction::Success;
            let mut token = TokenType::Ops;
            self.server
                .handle_message(
                    reader,
                    writer,
                    None::<&mut NoDax>,
                    &mut None,
                    &mut reduction,
                    &mut token,
                )
                .expect("handle_message");

            let out: OutHeader = self.mem.read_obj(GuestAddress(RESP_ADDR)).expect("read OutHeader");
            let body_len = (out.len as usize).saturating_sub(std::mem::size_of::<OutHeader>());
            let mut body = vec![0u8; body_len];
            self.mem
                .read_slice(&mut body, GuestAddress(RESP_ADDR + std::mem::size_of::<OutHeader>() as u64))
                .expect("read body");
            (out.error, body)
        }
    }

    /// The canonical guest-visible alias for the single allowed directory
    /// (FilterList presentation contract).
    const VOL_ALIAS: &str = "gen0";
    /// The alias a later generation (set-fs swap) may use; reuse of
    /// VOL_ALIAS would be refused by the filter.
    const NEXT_ALIAS: &str = "gen1";

    fn name_payload(name: &str) -> Vec<u8> {
        let mut v = name.as_bytes().to_vec();
        v.push(0);
        v
    }

    fn with_struct<T: ByteValued + Default>(name: &str) -> Vec<u8> {
        let mut v = T::default().as_slice().to_vec();
        v.extend_from_slice(&name_payload(name));
        v
    }

    /// The share root: one whitelisted agent dir + a sibling that is NOT
    /// whitelisted, holding data that must survive every attempt below.
    fn fixture(tag: &str) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
        let root = temp_dir(tag);
        let allowed = root.join("agent-a");
        let sibling = root.join("agent-b");
        fs::create_dir_all(&allowed).unwrap();
        fs::create_dir_all(&sibling).unwrap();
        fs::write(sibling.join("keep.txt"), b"victim-data").unwrap();
        (root, allowed, sibling)
    }

    fn root_entries(root: &std::path::Path) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(root)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    /// a guest-supplied NAME must be ONE path component. The FUSE
    /// protocol only ever carries one, so anything else is hostile — and it
    /// reaches the host untouched (`openat`/`unlinkat`/`mkdirat` resolve `..`
    /// against the REAL filesystem). Measured before the fix, with the parent
    /// INSIDE the whitelisted directory (so the share-root gate does not
    /// apply): create/unlink/rmdir with a "../…" name all SUCCEEDED —
    /// `unlink(agent-a, "../agent-b/keep.txt")` deleted a sibling tenant's
    /// file. Upstream virtiofsd leaves names unvalidated too but contains the
    /// blast radius with its process sandbox (`--sandbox`/chroot); sandswap
    /// runs this code in-process with no sandbox, so the escape lands on the
    /// pin: statfs at the share root is denied (was: the real host
    /// fstatvfs of the volumes filesystem leaked to every guest). RED with
    /// the root_gate_denies Statfs arm removed.
    #[test]
    fn test_statfs_at_root_is_denied() {
        let (root, allowed, _sibling) = fixture("statfs-root");
        let h = Harness::new(&root, &[allowed.to_str().unwrap()]);
        let (err, _) = h.call(Opcode::Statfs, ROOT_ID, &[]);
        assert_eq!(err, -libc::ENOENT, "statfs at the root must answer ENOENT (hidden)");
        // Control: statfs on a REAL inode (the allowed dir) still works.
        let (err, body) = h.call(Opcode::Lookup, ROOT_ID, &name_payload(VOL_ALIAS));
        assert_eq!(err, 0);
        let a_id = u64::from_le_bytes(body[0..8].try_into().unwrap());
        let (err2, _) = h.call(Opcode::Statfs, a_id, &[]);
        assert_eq!(err2, 0, "statfs on a mounted subdirectory must stay served");
    }

    /// regression pin: TmpFile (O_TMPFILE) creates an inode in the parent
    /// directory, so it is root-mutating even without a name operand. The
    /// passthrough does not implement tmpfile() yet (ENOSYS), which is why
    /// the gate must not rely on the handler: a later implementation would
    /// otherwise mint anonymous inodes in the shared root — host disk
    /// consumed by an object no cleanup path can see. RED with the TmpFile
    /// row moved back to the allow arm.
    #[test]
    fn test_tmpfile_refused_at_share_root_and_gate_pinned() {
        let (root, allowed, _sibling) = fixture("tmpfile-root-gate");
        let h = Harness::new(&root, &[allowed.to_str().unwrap()]);
        let before = root_entries(&root);

        // The classification itself: pins the gate before any tmpfile()
        // implementation exists.
        assert!(
            root_gate_denies(Opcode::TmpFile),
            "TmpFile must be root-gated: it CREATES an inode in the parent"
        );

        // Real request at the share root: answered hidden (ENOENT), like the
        // other root-mutating ops, and the host tree is untouched.
        let (err, _) = h.call(Opcode::TmpFile, ROOT_ID, &[]);
        assert_eq!(
            err,
            -libc::ENOENT,
            "TmpFile at the share root must answer ENOENT (hidden)"
        );

        // Control: below the root the opcode is NOT gate-refused — it reaches
        // the handler, which answers ENOSYS because the passthrough has no
        // tmpfile() implementation (the gate is root-scoped, not a blanket
        // denial of O_TMPFILE inside a volume).
        let (err, body) = h.call(Opcode::Lookup, ROOT_ID, &name_payload(VOL_ALIAS));
        assert_eq!(err, 0);
        let a_id = u64::from_le_bytes(body[0..8].try_into().unwrap());
        let (err2, _) = h.call(Opcode::TmpFile, a_id, &[]);
        assert_eq!(
            err2,
            -libc::ENOSYS,
            "an in-share TmpFile must reach the handler, not the root gate"
        );

        assert_eq!(root_entries(&root), before, "the root tree must be unchanged");
    }

    /// The allow-list DESCRIPTOR, not the path, is the authorization: after
    /// set-fs the exported directory can be renamed away and replaced by a
    /// symlink, and the root lookup must still serve the PINNED object. RED
    /// with the path re-resolved at lookup time (O_NOFOLLOW then answers
    /// ELOOP against the planted link, so the volume disappears).
    #[test]
    fn test_root_lookup_serves_the_pinned_object() {
        let (root, allowed, sibling) = fixture("pinned-fd");
        let h = Harness::new(&root, &[allowed.to_str().unwrap()]);

        // Swap the authorized directory for a symlink AFTER the filter pinned
        // its descriptor.
        let moved = root.join("agent-a-moved");
        fs::rename(&allowed, &moved).unwrap();
        std::os::unix::fs::symlink(&sibling, &allowed).unwrap();

        let (err, _) = h.call(Opcode::Lookup, ROOT_ID, &name_payload(VOL_ALIAS));
        assert_eq!(
            err, 0,
            "the root lookup must use the descriptor pinned at set-fs time, not re-resolve the path"
        );
        assert!(
            fs::symlink_metadata(&allowed).unwrap().file_type().is_symlink(),
            "control: the on-disk path must really be a symlink after the swap"
        );
    }

    /// regression pin: a guest-posted chain with NO writable region must be
    /// ANSWERED, never panic the server thread. The three sites were
    /// `w.split_at(size_of::<OutHeader>()).unwrap()` in `read()`, `readdir()`
    /// and `readdirplus()`; a panic there ran through the thread helper's
    /// exit event and took the whole VMM (every VM on the node) down.
    /// readdir/readdirplus are driven with `size == 0`, which passes the
    /// available_bytes() guard and still needs the header's bytes. RED with
    /// any of the three checked branches reverted to `.unwrap()`.
    #[test]
    fn test_short_writable_region_never_panics() {
        let (root, allowed, _sibling) = fixture("short-writable");
        let h = Harness::new(&root, &[allowed.to_str().unwrap()]);
        let read_in = ReadIn::default().as_slice().to_vec();
        for opcode in [Opcode::Read, Opcode::Readdir, Opcode::Readdirplus] {
            assert!(
                h.call_without_writable_region(opcode, 1, &read_in),
                "{:?} with no writable region panicked the dispatch",
                opcode
            );
        }
    }

    /// regression pin: Syncfs is refused at the share ROOT and on an IN-SHARE
    /// inode alike. The passthrough's implementation is `libc::syncfs(fd)` —
    /// filesystem-wide — so an in-share nodeid forces exactly the same
    /// host-wide writeback as the root one; leaving either reachable lets
    /// any guest drive node-wide I/O at will. RED with the handler restored
    /// (both calls answer 0).
    #[test]
    fn test_syncfs_refused_everywhere() {
        let (root, allowed, _sibling) = fixture("syncfs-refuse");
        let h = Harness::new(&root, &[allowed.to_str().unwrap()]);

        let (err, _) = h.call(Opcode::Syncfs, ROOT_ID, &[]);
        assert_eq!(
            err,
            -libc::ENOENT,
            "syncfs at the share root must be refused as hidden"
        );

        let (err, body) = h.call(Opcode::Lookup, ROOT_ID, &name_payload(VOL_ALIAS));
        assert_eq!(err, 0);
        let a_id = u64::from_le_bytes(body[0..8].try_into().unwrap());
        let (err2, _) = h.call(Opcode::Syncfs, a_id, &[]);
        assert_eq!(
            err2,
            -libc::ENOSYS,
            "an in-share syncfs must be refused too (libc::syncfs is filesystem-wide)"
        );

        // Control: Fsync on the same inode still needs a real handle, but
        // the opcode itself is NOT root-gated — the refusal is specific to
        // the filesystem-wide Syncfs (this asserts the gate did not turn
        // into a blanket freeze of the sync family).
        assert!(
            !root_gate_denies(Opcode::Fsync),
            "Fsync must stay served (per-file durability)"
        );
        assert!(root_gate_denies(Opcode::Syncfs));
    }

    /// pin: a NON-directory whitelist entry must be refused at
    /// FilterList init (was: accepted and announced to the guest as DT_DIR).
    /// RED with the S_ISDIR check removed.
    #[test]
    fn test_filter_list_rejects_non_directory_entries() {
        let (root, _allowed, _sibling) = fixture("nondir-filter");
        let plain = root.join("not-a-dir");
        std::fs::write(&plain, b"x").unwrap();
        let res = FilterList::new(ROOT_ID, &[plain.to_str().unwrap().to_string()], Some(VOL_ALIAS));
        // The entry must be silently DROPPED (warn), leaving an empty
        // fail-closed filter — a file can never become a root export.
        match res {
            Ok(f) => {
                assert!(
                    f.get_allow_dir("not-a-dir").is_err(),
                    "a file entry entered the export map "
                );
            }
            Err(_) => {} // refusing outright is equally acceptable
        }
    }

    /// pin: vm.set-fs must revoke the previous agent's inodes and
    /// open handles atomically with the allow-list swap. Inode-scoped ops
    /// consult no filter, so a nodeid that survives the swap is a
    /// cross-tenant read/write primitive by nodeid on a reused VM.
    /// RED with revoke_agent_state disabled: the stale getattr succeeds.
    #[test]
    fn test_set_fs_revokes_stale_inodes() {
        let (root, allowed, agent_b) = fixture("revoke-inodes");
        std::fs::write(agent_b.join("b-secret.txt"), b"agent-B-secret").unwrap();
        let h = Harness::new(&root, &[allowed.to_str().unwrap()]);

        // Establish agent-a's inode (Lookup root -> agent-a -> a file).
        let (err, body) = h.call(Opcode::Lookup, ROOT_ID, &name_payload(VOL_ALIAS));
        assert_eq!(err, 0);
        let a_id = u64::from_le_bytes(body[0..8].try_into().unwrap());
        std::fs::write(allowed.join("a-secret.txt"), b"agent-A-secret").unwrap();
        let (err, body) = h.call(Opcode::Lookup, a_id, &name_payload("a-secret.txt"));
        assert_eq!(err, 0);
        let a_file = u64::from_le_bytes(body[0..8].try_into().unwrap());
        let (err, _) = h.call(Opcode::Getattr, a_file, &GetattrIn::default().as_slice().to_vec());
        assert_eq!(err, 0, "pre-swap sanity: agent-a inode serves");

        // The guest released its references: the documented sequence is
        // umount → FORGETs land → set-fs, and the reuse tripwire refuses a
        // swap while un-FORGOTTEN references remain (see the dedicated
        // tripwire test below), so the forgets are part of the sequence this
        // test models. Forget has no reply — the return is ignored.
        let _ = h.call(Opcode::Forget, a_file, &ForgetIn { nlookup: 1 }.as_slice().to_vec());
        let _ = h.call(Opcode::Forget, a_id, &ForgetIn { nlookup: 1 }.as_slice().to_vec());

        // Switch the share to agent-b (the documented sequence: umount →
        // set-fs → bind; the revoke is atomic with the swap).
        h.server
            .update_filter(&[agent_b.to_str().unwrap().to_string()], Some(NEXT_ALIAS))
            .expect("update_filter");

        // The previous agent's nodeid is DEAD — getattr must fail (ebadf→EIO),
        // never serve the stale inode.
        let (err, _) = h.call(Opcode::Getattr, a_file, &GetattrIn::default().as_slice().to_vec());
        assert_ne!(err, 0, "ESCAPE: stale inode survived the set-fs swap");

        // The revoke must not wedge the share for the NEXT agent, with NO
        // manual root re-init: production has none. The /mnt/volumes FUSE
        // connection is established once per VM and agent switches never
        // re-INIT, so the root nodeid must survive the revoke itself
        // (a full clear makes this exact Lookup answer EBADF and every
        // post-switch mount(2) fail).
        let (err, body) = h.call(Opcode::Lookup, ROOT_ID, &name_payload(NEXT_ALIAS));
        assert_eq!(err, 0, "post-swap root Lookup must succeed without a re-init (root must survive the revoke)");
        let b_id = u64::from_le_bytes(body[0..8].try_into().unwrap());
        let (err, _) = h.call(Opcode::Getattr, b_id, &GetattrIn::default().as_slice().to_vec());
        assert_eq!(err, 0);
    }

    /// REUSE TRIPWIRE: a vm.set-fs that would swap away a LIVE export must
    /// be REFUSED while the guest still holds references into it — the
    /// device-side answer to a lying unmount reply (a process alive inside
    /// the volume pins its dentries; the warden claimed they were gone).
    /// RED with the tripwire check removed: the swap succeeds silently.
    #[test]
    fn test_set_fs_refuses_while_previous_tenant_holds_references() {
        let (root, allowed, agent_b) = fixture("tripwire-refs");
        let h = Harness::new(&root, &[allowed.to_str().unwrap()]);

        // Agent-a's presence: leaked lookup references (one per successful
        // LOOKUP reply — the guest kernel's dentry pins).
        let (err, body) = h.call(Opcode::Lookup, ROOT_ID, &name_payload(VOL_ALIAS));
        assert_eq!(err, 0);
        let a_id = u64::from_le_bytes(body[0..8].try_into().unwrap());
        std::fs::write(allowed.join("a-secret.txt"), b"x").unwrap();
        let (err, body) = h.call(Opcode::Lookup, a_id, &name_payload("a-secret.txt"));
        assert_eq!(err, 0);
        let _a_file = u64::from_le_bytes(body[0..8].try_into().unwrap());

        // The swap to agent-b is refused BY NAME, with the counts, and the
        // LIVE allow-list is untouched (no swap, no revoke happened).
        let err = h
            .server
            .update_filter(&[agent_b.to_str().unwrap().to_string()], Some(NEXT_ALIAS))
            .expect_err("swap with live references must be refused");
        match err {
            Error::PreviousTenantRefs { handles, inode_refs } => {
                assert_eq!(handles, 0, "no files were opened in this test");
                assert!(inode_refs >= 2, "two leaked lookups must be counted, got {}", inode_refs);
            }
            other => panic!("expected PreviousTenantRefs, got {:?}", other),
        }
        // Old export still live and still serving: the refusal must not have
        // revoked anything either.
        let (err, _) = h.call(Opcode::Getattr, a_id, &GetattrIn::default().as_slice().to_vec());
        assert_eq!(err, 0, "the refused swap must leave the old export untouched");
        let filter = h.server.root_filter.lock().unwrap();
        assert_eq!(
            filter.get_allow_dir(VOL_ALIAS).unwrap().0,
            allowed.to_string_lossy().into_owned(),
            "the live allow-list must still name the OLD export"
        );
        drop(filter);

        // Release the references (the guest's umount path): the same swap now
        // succeeds — the tripwire is a gate on liveness, not a deadlock.
        // Forget has no reply; returns ignored.
        let _ = h.call(Opcode::Forget, _a_file, &ForgetIn { nlookup: 1 }.as_slice().to_vec());
        let _ = h.call(Opcode::Forget, a_id, &ForgetIn { nlookup: 1 }.as_slice().to_vec());
        h.server
            .update_filter(&[agent_b.to_str().unwrap().to_string()], Some(NEXT_ALIAS))
            .expect("swap must succeed once the references are released");
    }

    /// The tripwire's first-attach exemption: a VM whose live allow-list is
    /// EMPTY (fresh boot, nothing exported yet) must not be gated — there is
    /// Root readdir's "." entry must report the FUSE root nodeid, not the
    /// backing filesystem's inode (an unnecessary host-side leak).
    #[test]
    fn test_root_dot_dirent_uses_root_id() {
        let filter = FilterList::new(crate::fuse::ROOT_ID, &[], None).unwrap();
        let entries = filter.get_root_dirents();
        assert!(!entries.is_empty());
        assert_eq!(entries[0].name, ".");
        assert_eq!(entries[0].ino, crate::fuse::ROOT_ID);
    }

    /// The alias history is the WHOLE lifetime, not just the previous
    /// generation: A→B→A must refuse A. With only the last alias checked, a
    /// late mount from the original generation A would resolve against the
    /// new export instead of failing ENOENT.
    #[test]
    fn test_alias_replay_is_refused_across_generations() {
        let (root, allowed, agent_b) = fixture("alias-replay");
        let h = Harness::new(&root, &[allowed.to_str().unwrap()]);
        h.server
            .update_filter(&[agent_b.to_str().unwrap().to_string()], Some(NEXT_ALIAS))
            .expect("gen1 with a fresh alias");

        let err = h
            .server
            .update_filter(&[allowed.to_str().unwrap().to_string()], Some(VOL_ALIAS))
            .expect_err("gen2 reusing gen0's alias must be refused");
        assert!(
            format!("{err:?}").contains("already used"),
            "unexpected refusal: {:?}",
            err
        );
        // The refused update did not half-apply: gen1's alias still resolves,
        // the replayed one is gone.
        let (err, _) = h.call(Opcode::Lookup, ROOT_ID, &name_payload(NEXT_ALIAS));
        assert_eq!(err, 0, "gen1 alias must stay live after the refusal");
        let (err, _) = h.call(Opcode::Lookup, ROOT_ID, &name_payload(VOL_ALIAS));
        assert_eq!(err, -libc::ENOENT, "replayed alias must not resolve");
    }

    /// no previous tenant whose references could matter.
    #[test]
    fn test_set_fs_first_attach_is_not_gated() {
        let (root, allowed, _agent_b) = fixture("tripwire-first");
        // Empty allow-list: the fail-closed CLEAN state of a fresh VM.
        let h = Harness::new(&root, &[]);
        // A stray reference exists (a root lookup that leaked, e.g. boot-time
        // probing) — it belongs to NO export, so it must not block the first
        // attach.
        let _ = h.call(Opcode::Lookup, ROOT_ID, &name_payload("anything"));
        h.server
            .update_filter(&[allowed.to_str().unwrap().to_string()], Some(VOL_ALIAS))
            .expect("first attach must not be gated by the tripwire");
    }

    /// host as the FUSE daemon's uid (a member of the shared storage group).
    #[test]
    fn test_name_validation_blocks_path_escape() {
        let (root, allowed, sibling) = fixture("name-escape");
        let h = Harness::new(&root, &[allowed.to_str().unwrap()]);
        let (err, body) = h.call(Opcode::Lookup, ROOT_ID, &name_payload(VOL_ALIAS));
        assert_eq!(err, 0);
        let allowed_id = u64::from_le_bytes(body[0..8].try_into().unwrap());
        let before = root_entries(&root);

        // Every guest-supplied name that is not a single component is ENOENT,
        // whatever the parent is.
        for bad in [
            "..",
            ".",
            "../agent-b",
            "../agent-b/keep.txt",
            "evil/../../agent-b",
            "x/y",
            "",
        ] {
            let (err, _) = h.call(Opcode::Lookup, allowed_id, &name_payload(bad));
            assert_eq!(err, -libc::ENOENT, "lookup({bad:?}) must be denied");
        }
        let (err, _) = h.call(Opcode::Lookup, ROOT_ID, &name_payload(".."));
        assert_eq!(err, -libc::ENOENT, "lookup at the root must stay denied too");

        // The mutating class, from INSIDE the whitelisted dir.
        // SETXATTR_EXT is off in this harness, so the payload starts with the
        // 8-byte compat struct (size, flags) followed by name\0 + value.
        let mut sym = vec![];
        sym.extend_from_slice(&SetxattrInCompat { size: 1, flags: 0 }.as_slice());
        sym.extend_from_slice(&name_payload("../agent-b/keep.txt"));
        sym.push(b'v');
        let cases: Vec<(Opcode, Vec<u8>)> = vec![
            (Opcode::Mkdir, with_struct::<MkdirIn>("../escaped-dir")),
            (Opcode::Create, with_struct::<CreateIn>("../escaped-file")),
            (Opcode::Mknod, with_struct::<MknodIn>("../escaped-node")),
            (
                Opcode::Symlink,
                {
                    let mut v = name_payload("../escaped-link");
                    v.extend_from_slice(&name_payload("/etc/hostname"));
                    v
                },
            ),
            (Opcode::Unlink, name_payload("../agent-b/keep.txt")),
            (Opcode::Rmdir, name_payload("../agent-b")),
            (Opcode::Setxattr, sym),
        ];
        for (op, payload) in cases {
            let (err, _) = h.call(op, allowed_id, &payload);
            assert_eq!(err, -libc::ENOENT, "op {op:?} with a ../ name must be denied");
        }
        // Rename: both names validated.
        let mut p = RenameIn { newdir: ROOT_ID }.as_slice().to_vec();
        p.extend_from_slice(&name_payload("../agent-b"));
        p.extend_from_slice(&name_payload("gone"));
        assert_eq!(h.call(Opcode::Rename, allowed_id, &p).0, -libc::ENOENT);
        let mut p = RenameIn { newdir: ROOT_ID }.as_slice().to_vec();
        p.extend_from_slice(&name_payload("inner"));
        p.extend_from_slice(&name_payload("../escaped"));
        assert_eq!(h.call(Opcode::Rename, allowed_id, &p).0, -libc::ENOENT);

        // Nothing moved, nothing was destroyed.
        assert_eq!(root_entries(&root), before, "the share root changed");
        assert_eq!(
            fs::read(sibling.join("keep.txt")).unwrap(),
            b"victim-data",
            "the sibling tenant's data was damaged"
        );
        // And the same opcodes with a LEGAL name still work (the check is a
        // single-component rule, not a blanket denial).
        let (err, _) = h.call(Opcode::Mkdir, allowed_id, &with_struct::<MkdirIn>("legal-sub"));
        assert_eq!(err, 0, "a legal single-component name must still work");
        assert!(allowed.join("legal-sub").is_dir());
    }

    #[test]
    fn test_root_lookup_and_readdir_are_the_only_visible_surface() {
        let (root, allowed, _sibling) = fixture("gate-controls");
        let h = Harness::new(&root, &[allowed.to_str().unwrap()]);

        // Control: the whitelisted name resolves (the gate is not a blanket deny).
        let (err, body) = h.call(Opcode::Lookup, ROOT_ID, &name_payload(VOL_ALIAS));
        assert_eq!(err, 0, "whitelisted root lookup must succeed");
        // ...and its inode is usable as a parent for later ops.
        let nodeid = u64::from_le_bytes(body[0..8].try_into().unwrap());
        assert!(nodeid > ROOT_ID);

        // ALIAS PIN: the ACTIVE volume's real basename must itself read as
        // ENOENT — the guest can spell only the alias, so no path, listing or
        // mountinfo field can ever carry the real (secret) name.
        let (err, _) = h.call(Opcode::Lookup, ROOT_ID, &name_payload("agent-a"));
        assert_eq!(err, -libc::ENOENT, "the real volume basename must be invisible at the share root");
        // The sibling is denied AS ENOENT — indistinguishable from a
        // non-existent name. This is the oracle pin: the deny path used to
        // answer EIO (ErrorKind::NotFound carries no raw errno), which told a
        // guest that the name EXISTS but is filtered.
        let (err, _) = h.call(Opcode::Lookup, ROOT_ID, &name_payload("agent-b"));
        assert_eq!(err, -libc::ENOENT, "a hidden sibling must read as non-existent");
        let (err, _) = h.call(Opcode::Lookup, ROOT_ID, &name_payload("no-such-name"));
        assert_eq!(err, -libc::ENOENT, "a genuinely absent name reads the same way");
    }

    #[test]
    fn test_root_level_mutating_ops_are_denied_and_touch_nothing() {
        for tag in ["mkdir", "mknod", "create", "unlink", "rmdir", "symlink", "link", "setxattr"] {
            let (root, allowed, sibling) = fixture(&format!("gate-{tag}"));
            let h = Harness::new(&root, &[allowed.to_str().unwrap()]);
            let before = root_entries(&root);

            let (opcode, payload) = match tag {
                "mkdir" => (Opcode::Mkdir, with_struct::<MkdirIn>("new-dir")),
                "mknod" => (Opcode::Mknod, with_struct::<MknodIn>("new-node")),
                "create" => (Opcode::Create, with_struct::<CreateIn>("new-file")),
                // Acting on a REAL sibling entry: the strongest form — the
                // data is there, and the op must not reach it.
                "unlink" => (Opcode::Unlink, name_payload("agent-b/keep.txt")),
                "rmdir" => (Opcode::Rmdir, name_payload("agent-b")),
                "symlink" => (Opcode::Symlink, name_payload("new-link")),
                "link" => (Opcode::Link, with_struct::<LinkIn>("new-hardlink")),
                "setxattr" => (Opcode::Setxattr, with_struct::<SetxattrIn>("agent-b/keep.txt")),
                // Nodeid-scoped mutation of the export root itself
                // (chmod/chown/utimens on the parent of every tenant volume).
                "setattr" => (Opcode::Setattr, with_struct::<SetattrIn>("new-name")),
                other => panic!("unhandled {}", other),
            };

            let (err, _) = h.call(opcode, ROOT_ID, &payload);
            assert_eq!(
                err,
                -libc::ENOENT,
                "{tag} at the share root must be denied as ENOENT (got {err})"
            );

            // The side effect must not have happened: same entries, same data.
            assert_eq!(root_entries(&root), before, "{tag} changed the share root");
            assert_eq!(
                fs::read(sibling.join("keep.txt")).unwrap(),
                b"victim-data",
                "{tag} damaged the sibling's data"
            );
        }

        // Rename is the two-parent case: gated at the dispatch site for the
        // OLD parent and inside do_rename for the NEW one. BOTH opcodes:
        // Rename2 (45) has its own handler and was NOT covered by the first
        // version of this gate.
        let (root, allowed, sibling) = fixture("gate-rename");
        let h = Harness::new(&root, &[allowed.to_str().unwrap()]);
        let before = root_entries(&root);

        // old parent = root, new parent = root
        let mut payload = RenameIn { newdir: ROOT_ID }.as_slice().to_vec();
        payload.extend_from_slice(&name_payload("agent-b"));
        payload.extend_from_slice(&name_payload("moved"));
        let (err, _) = h.call(Opcode::Rename, ROOT_ID, &payload);
        assert_eq!(err, -libc::ENOENT, "rename out of the share root must be denied");

        // old parent = a whitelisted dir, new parent = root: only the second
        // check catches this one.
        let (err, body) = h.call(Opcode::Lookup, ROOT_ID, &name_payload(VOL_ALIAS));
        assert_eq!(err, 0);
        let allowed_id = u64::from_le_bytes(body[0..8].try_into().unwrap());
        let mut payload = RenameIn { newdir: ROOT_ID }.as_slice().to_vec();
        payload.extend_from_slice(&name_payload("inner"));
        payload.extend_from_slice(&name_payload("escaped"));
        let (err, _) = h.call(Opcode::Rename, allowed_id, &payload);
        assert_eq!(
            err,
            -libc::ENOENT,
            "rename INTO the share root must be denied (second-parent gate)"
        );

        assert_eq!(root_entries(&root), before, "rename changed the share root");
        assert!(sibling.join("keep.txt").exists());

        // Rename2: the same two gated directions, through its own handler.
        let mut payload = Rename2In { newdir: allowed_id, flags: 0, padding: 0 }.as_slice().to_vec();
        payload.extend_from_slice(&name_payload("agent-b"));
        payload.extend_from_slice(&name_payload("moved"));
        let (err, _) = h.call(Opcode::Rename2, ROOT_ID, &payload);
        assert_eq!(err, -libc::ENOENT, "Rename2 out of the share root must be denied");
        let mut payload = Rename2In { newdir: ROOT_ID, flags: 0, padding: 0 }.as_slice().to_vec();
        payload.extend_from_slice(&name_payload("inner"));
        payload.extend_from_slice(&name_payload("escaped"));
        let (err, _) = h.call(Opcode::Rename2, allowed_id, &payload);
        assert_eq!(err, -libc::ENOENT, "Rename2 INTO the share root must be denied");
        assert_eq!(root_entries(&root), before, "Rename2 changed the share root");
        assert!(sibling.join("keep.txt").exists(), "Rename2 moved the sibling's data");
    }

    /// The share root is the persistent transport anchor for the VM's
    /// /mnt/volumes mount. A guest-forged FORGET(ROOT_ID) / BatchForget root
    /// entry / DESTROY must not evict it — otherwise every later path walk
    /// (including the NEXT tenant's mount) fails EBADF and the VM is wedged.
    #[test]
    fn test_guest_cannot_forget_or_destroy_the_share_root() {
        let (root, allowed, _sibling) = fixture("root-pin");
        let h = Harness::new(&root, &[allowed.to_str().unwrap()]);

        // Single FORGET with a count that would saturate the root refcount.
        let payload = ForgetIn { nlookup: u64::MAX }.as_slice().to_vec();
        let (err, _) = h.call(Opcode::Forget, ROOT_ID, &payload);
        assert_eq!(err, 0);
        let (err, _) = h.call(Opcode::Lookup, ROOT_ID, &name_payload(VOL_ALIAS));
        assert_eq!(err, 0, "FORGET(ROOT_ID) must not evict the share root");

        // BatchForget carries the same protection.
        let mut payload = BatchForgetIn { count: 1, dummy: 0 }.as_slice().to_vec();
        payload.extend_from_slice(
            &ForgetOne {
                nodeid: ROOT_ID,
                nlookup: u64::MAX,
            }
            .as_slice(),
        );
        let (err, _) = h.call(Opcode::BatchForget, ROOT_ID, &payload);
        assert_eq!(err, 0);
        let (err, _) = h.call(Opcode::Lookup, ROOT_ID, &name_payload(VOL_ALIAS));
        assert_eq!(
            err, 0,
            "BatchForget(ROOT_ID) must not evict the share root"
        );

        // DESTROY (the warden never unmounts the share) keeps the root too.
        let (err, _) = h.call(Opcode::Destroy, ROOT_ID, &[]);
        assert_eq!(err, 0);
        let (err, _) = h.call(Opcode::Lookup, ROOT_ID, &name_payload(VOL_ALIAS));
        assert_eq!(err, 0, "DESTROY must not wedge the next tenant's mount");
    }

    /// update_filter must take the same lock root lookups hold across
    /// their allow-list snapshot AND inode insertion. Holding it here proves
    /// the swap+revoke cannot run in the middle of a lookup.
    #[test]
    fn test_update_filter_takes_the_root_lookup_lock() {
        let (root, allowed, _sibling) = fixture("filter-lock");
        let h = Harness::new(&root, &[allowed.to_str().unwrap()]);
        let guard = h.server.root_filter.as_ref().lock().unwrap();
        let finished = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let finished_in_thread = finished.clone();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                h.server.update_filter(&[], None).unwrap();
                finished_in_thread.store(true, std::sync::atomic::Ordering::SeqCst);
            });
            std::thread::sleep(std::time::Duration::from_millis(100));
            assert!(
                !finished.load(std::sync::atomic::Ordering::SeqCst),
                "update_filter must wait for the root-filter lock"
            );
            drop(guard);
        });
        assert!(
            finished.load(std::sync::atomic::Ordering::SeqCst),
            "update_filter must complete once the lock is released"
        );
    }

    /// completeness: every way a guest can spell a NAME, against every
    /// name-carrying opcode. Legal single-component names must still work
    /// (the rule is a component rule, not a blanket denial).
    #[test]
    fn test_name_spelling_matrix() {
        let (root, allowed, sibling) = fixture("names");
        let h = Harness::new(&root, &[allowed.to_str().unwrap()]);
        let (err, body) = h.call(Opcode::Lookup, ROOT_ID, &name_payload(VOL_ALIAS));
        assert_eq!(err, 0);
        let a = u64::from_le_bytes(body[0..8].try_into().unwrap());
        let before = root_entries(&root);

        // Hostile spellings: all must be ENOENT on every name-carrying op.
        let hostile: Vec<Vec<u8>> = vec![
            b"..".to_vec(),
            b".".to_vec(),
            b"../agent-b/keep.txt".to_vec(),
            b"sub/../../agent-b".to_vec(),
            b"/etc/passwd".to_vec(),
            b"//etc/passwd".to_vec(),
            b"x/".to_vec(),
            b"/".to_vec(),
            b"\x2e\x2e".to_vec(),          // literal backslash text, must be a LEGAL name (control below)
        ];
        let ops: Vec<(Opcode, fn(&str) -> Vec<u8>)> = vec![
            (Opcode::Lookup, |n| name_payload(n)),
            (Opcode::Mkdir, |n| with_struct::<MkdirIn>(n)),
            (Opcode::Create, |n| with_struct::<CreateIn>(n)),
            (Opcode::Mknod, |n| with_struct::<MknodIn>(n)),
            (Opcode::Unlink, |n| name_payload(n)),
            (Opcode::Rmdir, |n| name_payload(n)),
        ];
        for (op, mk) in &ops {
            for bad in &hostile {
                let name = String::from_utf8_lossy(bad).into_owned();
                if name == "\\x2e\\x2e" {
                    continue; // control handled below
                }
                let (err, _) = h.call(*op, a, &mk(&name));
                assert_eq!(err, -libc::ENOENT, "{op:?}({bad:?}) must be denied");
            }
        }
        // Rename: every hostile spelling in EITHER position.
        for bad in &hostile {
            let name = String::from_utf8_lossy(bad).into_owned();
            if name == "\\x2e\\x2e" {
                continue;
            }
            for (old, new) in [(bad.as_slice(), b"ok".as_slice()), (b"ok".as_slice(), bad.as_slice())] {
                let mut p = RenameIn { newdir: a }.as_slice().to_vec();
                p.extend_from_slice(&name_payload(std::str::from_utf8(old).unwrap()));
                p.extend_from_slice(&name_payload(std::str::from_utf8(new).unwrap()));
                assert_eq!(h.call(Opcode::Rename, a, &p).0, -libc::ENOENT);
            }
        }

        // LEGAL names that merely LOOK odd must still work: "...", a
        // backslash in the name, a 200-byte name, a non-UTF-8 byte.
        assert_eq!(h.call(Opcode::Mkdir, a, &with_struct::<MkdirIn>("...")).0, 0);
        assert!(allowed.join("...").is_dir());
        assert_eq!(h.call(Opcode::Mkdir, a, &with_struct::<MkdirIn>("a\\x2e\\x2e b")).0, 0);
        let long = "n".repeat(200);
        assert_eq!(h.call(Opcode::Mkdir, a, &with_struct::<MkdirIn>(&long)).0, 0);
        // Non-UTF-8 single component (raw bytes, not a string)
        let mut nb = vec![0x80u8, 0x81, 0x82];
        nb.push(0);
        assert_eq!(h.call(Opcode::Mkdir, a, {
            let mut v = MkdirIn::default().as_slice().to_vec();
            v.extend_from_slice(&nb);
            v
        }
        .as_slice()).0, 0, "a non-UTF-8 single component is a legal name");

        // Nothing appeared outside the agent's dir.
        assert_eq!(root_entries(&root), before, "the share root changed");
        assert!(sibling.join("keep.txt").exists());
    }

    /// completeness: the FILE-TYPE primitives — a symlink the guest
    /// planted must not be followed by the daemon, a hardlink to a directory
    /// must fail, and a device node must need CAP_MKNOD (the daemon has none).
    #[test]
    fn test_file_type_primitives() {
        let (root, allowed, sibling) = fixture("filetypes");
        let h = Harness::new(&root, &[allowed.to_str().unwrap()]);
        let (_, body) = h.call(Opcode::Lookup, ROOT_ID, &name_payload(VOL_ALIAS));
        let a = u64::from_le_bytes(body[0..8].try_into().unwrap());

        // 1. Plant a symlink INSIDE the agent dir pointing at the sibling.
        let mut sym = name_payload("planted-link");
        sym.extend_from_slice(&name_payload("../agent-b/keep.txt"));
        assert_eq!(h.call(Opcode::Symlink, a, &sym).0, 0, "legal symlink creation must work");
        assert!(allowed.join("planted-link").is_symlink());

        // 2. Resolve it through the daemon: the guest gets the SYMLINK (the
        //    kernel does the following through its own, filter-gated lookups).
        let (err, body) = h.call(Opcode::Lookup, a, &name_payload("planted-link"));
        assert_eq!(err, 0);
        let link_ino = u64::from_le_bytes(body[0..8].try_into().unwrap());
        // READLINK must return the planted text — proof the daemon treats the
        // inode as a symlink and never followed it on the host.
        let (err, body) = h.call(Opcode::Readlink, link_ino, &[]);
        assert_eq!(err, 0);
        let text = String::from_utf8_lossy(&body).trim_end_matches('\0').to_string();
        assert_eq!(text, "../agent-b/keep.txt");
        // GETATTR on that inode must report S_IFLNK (never the target's mode):
        // the reopen-through-/proc guard (`is_safe_inode`) only reopens
        // S_IFREG/S_IFDIR, so a symlink inode is handed back untouched.
        let (err, body) = h.call(Opcode::Getattr, link_ino, &GetattrIn::default().as_slice().to_vec());
        assert_eq!(err, 0);
        // AttrOut: attr_valid(8) attr_valid_nsec(4) padding(4) + Attr{ino,size,
        // blocks,atime,mtime,ctime = 48, then 3*4 nsec, then mode}
        let mode = u32::from_le_bytes(body[16 + 48 + 12..16 + 48 + 16].try_into().unwrap());
        assert_eq!(mode & libc::S_IFMT, libc::S_IFLNK, "daemon followed the symlink (mode={mode:o})");

        // 3. Hardlink to a DIRECTORY (the share root) must fail.
        let mut l = LinkIn { oldnodeid: ROOT_ID }.as_slice().to_vec();
        l.extend_from_slice(&name_payload("hardlinked-root"));
        let (err, _) = h.call(Opcode::Link, a, &l);
        assert_ne!(err, 0, "hardlinking a directory must fail");
        assert!(!allowed.join("hardlinked-root").exists());

        // 4. Device node. In PRODUCTION the daemon (sandvmm, uid 987) carries
        //    no capabilities at all — e2e/seccomp.sh pins CapEff to NET_ADMIN
        //    only — so mknod of a char device is EPERM, and the volumes mount
        //    is `nodev` regardless (storage contract row 9), making any node
        //    that did appear inert. A root-run unit harness holds CAP_MKNOD, so
        //    the assertion is profile-aware instead of pretending.
        let mut m = MknodIn {
            mode: libc::S_IFCHR | 0o666,
            rdev: 0x0101, // /dev/mem (1,1) — the classic target
            umask: 0,
            padding: 0,
        }
        .as_slice()
        .to_vec();
        m.extend_from_slice(&name_payload("evil-dev"));
        let (err, _) = h.call(Opcode::Mknod, a, &m);
        if unsafe { libc::geteuid() } == 0 {
            // Harness runs as root: creation succeeds here — the production
            // containment is the missing CAP_MKNOD (pinned by the identity e2e)
            // plus the nodev mount, not this code path.
            let _ = fs::remove_file(allowed.join("evil-dev"));
        } else {
            assert_ne!(err, 0, "mknod of a char device must fail without CAP_MKNOD");
        }

        // 5. A FIFO needs no capability: it is a LEGAL, inert entry (nodev has
        //    no bearing on FIFOs; it stays inside the agent's own directory).
        let mut fifo = MknodIn {
            mode: libc::S_IFIFO | 0o600,
            rdev: 0,
            umask: 0,
            padding: 0,
        }
        .as_slice()
        .to_vec();
        fifo.extend_from_slice(&name_payload("legal-fifo"));
        assert_eq!(h.call(Opcode::Mknod, a, &fifo).0, 0, "a FIFO inside the agent dir is legal");
        assert!(allowed.join("legal-fifo").exists());

        // 6. The sibling is untouched by any of it.
        assert_eq!(fs::read(sibling.join("keep.txt")).unwrap(), b"victim-data");
        assert_eq!(root_entries(&root), vec!["agent-a".to_string(), "agent-b".to_string()]);
    }

    #[test]
    fn test_mutating_ops_inside_the_whitelisted_dir_still_work() {
        // The gate must be ROOT-SCOPED: the same opcodes one level down are the
        // agent's normal filesystem and must keep working.
        let (root, allowed, _sibling) = fixture("gate-inside");
        let h = Harness::new(&root, &[allowed.to_str().unwrap()]);

        let (err, body) = h.call(Opcode::Lookup, ROOT_ID, &name_payload(VOL_ALIAS));
        assert_eq!(err, 0);
        let allowed_id = u64::from_le_bytes(body[0..8].try_into().unwrap());

        let (err, body) = h.call(Opcode::Mkdir, allowed_id, &with_struct::<MkdirIn>("sub"));
        assert_eq!(err, 0, "mkdir inside the agent dir must succeed");
        let sub_id = u64::from_le_bytes(body[0..8].try_into().unwrap());
        assert!(allowed.join("sub").is_dir());

        let (err, _) = h.call(Opcode::Create, sub_id, &with_struct::<CreateIn>("f.txt"));
        assert_eq!(err, 0, "create inside the agent dir must succeed");
        assert!(allowed.join("sub/f.txt").is_file());

        let (err, _) = h.call(Opcode::Unlink, sub_id, &name_payload("f.txt"));
        assert_eq!(err, 0, "unlink inside the agent dir must succeed");
        let (err, _) = h.call(Opcode::Rmdir, allowed_id, &name_payload("sub"));
        assert_eq!(err, 0, "rmdir inside the agent dir must succeed");
        assert!(!allowed.join("sub").exists());
    }

    /// — the ONE host-side bound on how much work a single request can
    /// ask for, and therefore on how long any name can be.
    ///
    /// `handle_message` refuses a request whose header claims more than
    /// `MAX_BUFFER_SIZE + FUSE_BUFFER_HEADER_SIZE` (1 MiB + 4 KiB) *before*
    /// dispatching, so a name can never exceed that — no matter what the guest
    /// kernel is. That matters because the guest kernel's own limits
    /// (`PATH_MAX`, `NAME_MAX` = 255) are NOT a bound this daemon may lean on:
    /// the isolation model assumes the guest kernel can be replaced, which is
    /// the same reason names are validated at all. What this daemon does per
    /// request — the name scan included — is bounded by this gate.
    ///
    /// Pinned at the boundary, both sides: a request AT the cap is handled (the
    /// comparison is `>`, so the documented limit is inclusive), and one byte
    /// over is answered ENOMEM instead of reaching any handler.
    #[test]
    fn test_oversize_request_is_rejected_before_dispatch() {
        // Own memory layout: a request at the cap is just over 1 MiB, so the
        // shared 64 KiB fixture cannot carry it.
        const MEM_SIZE: usize = 4 << 20;
        const REQ_ADDR: u64 = 0x1000;
        const RESP_ADDR: u64 = 2 << 20;
        const CAP: u32 = MAX_BUFFER_SIZE + FUSE_BUFFER_HEADER_SIZE;

        let (root, allowed, _sibling) = fixture("length-gate");
        let h = Harness::new(&root, &[allowed.to_str().unwrap()]);
        let mem = GuestMemoryMmap::<AtomicBitmap>::from_ranges(&[(GuestAddress(0), MEM_SIZE)])
            .expect("guest memory");

        // A LOOKUP at the share root whose name fills the whole payload: the
        // filter denies it (ENOENT) — that answer IS the proof the handler ran.
        let send = |len: u32| -> i32 {
            let payload_len = (len - std::mem::size_of::<InHeader>() as u32) as usize;
            let mut req = Vec::with_capacity(len as usize);
            let hdr = InHeader {
                len,
                opcode: Opcode::Lookup as u32,
                unique: 7,
                nodeid: ROOT_ID,
                uid: 0,
                gid: 0,
                pid: 1,
                total_extlen: 0,
                padding: 0,
            };
            req.extend_from_slice(hdr.as_slice());
            req.extend(std::iter::repeat(b'a').take(payload_len - 1));
            req.push(0); // the name's NUL terminator
            assert_eq!(req.len(), len as usize);
            mem.write_slice(&req, GuestAddress(REQ_ADDR))
                .expect("write request");
            mem.write_slice(&vec![0u8; RESP_LEN as usize], GuestAddress(RESP_ADDR))
                .expect("clear reply");

            let queue = MockSplitQueue::new(&mem, 16);
            let chain = queue
                .build_desc_chain(&[
                    Descriptor::new(REQ_ADDR, req.len() as u32, VIRTQ_DESC_F_NEXT, 1),
                    Descriptor::new(RESP_ADDR, RESP_LEN, VIRTQ_DESC_F_WRITE, 0),
                ])
                .expect("build_desc_chain");
            let reader = Reader::new(&mem, chain.clone()).expect("Reader::new");
            let writer = Writer::new(&mem, chain).expect("Writer::new");

            let mut reduction = BucketReduction::Success;
            let mut token = TokenType::Ops;
            h.server
                .handle_message(
                    reader,
                    writer,
                    None::<&mut NoDax>,
                    &mut None,
                    &mut reduction,
                    &mut token,
                )
                .expect("handle_message");
            let out: OutHeader = mem.read_obj(GuestAddress(RESP_ADDR)).expect("read OutHeader");
            out.error
        };

        let at_cap = send(CAP);
        assert_eq!(
            at_cap,
            -libc::ENOENT,
            "a request AT the cap must be handled (the limit is inclusive), got {at_cap}"
        );

        let over = send(CAP + 1);
        assert_eq!(
            over,
            -libc::ENOMEM,
            "a request OVER the cap must be refused by the length gate before dispatch, got {over} \
             (ENOENT/-2 or ENAMETOOLONG/-36 would mean the name was parsed and dispatched)"
        );
    }

    fn cstr_local(bytes: &[u8]) -> CString {
        CString::new(bytes).unwrap()
    }

    // ── hostile-input property tests for the allow-list ─────────────────
    // (the fuzz crate drives the same surface with arbitrary bytes; these
    // pin the SECURITY-relevant invariants deterministically in CI)

    #[test]
    fn filter_refuses_parent_component_entries() {
        // A whitelist entry containing ".." must be REFUSED with an error
        // and leave the previous list fully in place (never a widened one).
        let a = temp_dir("pp-a");
        let mut base = FilterList::new(1, &[a.to_str().unwrap().to_string()], Some(VOL_ALIAS)).unwrap();
        let bad = format!("{}/../escape", a.display());
        assert!(base.update(&[bad], Some(NEXT_ALIAS), None).is_err(), "a .. entry must be refused");
        // The previous whitelist survived: the old alias still resolves to `a`.
        assert!(matches!(
            base.root_lookup(&cstr_local(VOL_ALIAS.as_bytes())),
            RootLookup::Allowed((p, _, _)) if p == a
        ));
    }

    #[test]
    fn filter_alias_is_stable_and_name_never_leaks() {
        // Exactly one entry presents under the supplied alias; the REAL basename must never
        // appear as a root key (alias contract: the seed-derived name is a
        // host-side secret).
        let secret_name = "sf-a51f3c2d9e8f7a6b5c4d";
        let dir = temp_dir(secret_name);
        let f = FilterList::new(1, &[dir.to_str().unwrap().to_string()], Some(VOL_ALIAS)).unwrap();
        assert!(matches!(f.root_lookup(&cstr_local(VOL_ALIAS.as_bytes())), RootLookup::Allowed(_)));
        assert!(matches!(f.root_lookup(&cstr_local(secret_name.as_bytes())), RootLookup::Denied));
        // Non-UTF-8 names can never match the UTF-8 key set: denied, no panic.
        assert!(matches!(f.root_lookup(&cstr_local(&[0xff, 0xfe, b'v', b'o', b'l'])), RootLookup::Denied));
    }

    #[test]
    fn filter_empty_whitelist_hides_everything() {
        // The fail-closed CLEAN state: no entry, no alias, nothing resolves.
        let f = FilterList::new(1, &[], None).unwrap();
        assert_eq!(f.entry_count(), 0);
        assert!(matches!(f.root_lookup(&cstr_local(VOL_ALIAS.as_bytes())), RootLookup::Denied));
        assert!(matches!(f.root_lookup(&cstr_local(b"")), RootLookup::Denied));
    }

    #[test]
    fn filter_non_directory_entry_is_dropped_not_exported() {
        // A file (not a dir) in the whitelist is skipped with a warn — never
        // announced as DT_DIR.
        let dir = temp_dir("nd");
        let file_path = dir.join("notadir");
        fs::write(&file_path, b"x").unwrap();
        let f = FilterList::new(1, &[file_path.to_str().unwrap().to_string()], Some(VOL_ALIAS)).unwrap();
        assert_eq!(f.entry_count(), 0, "a non-directory must not enter the export map");
    }

    #[test]
    fn filter_duplicate_entries_present_once() {
        // The same host dir reached twice keeps ONE alias (aliases cannot
        // collide by construction).
        let dir = temp_dir("dup");
        let entry = dir.to_str().unwrap().to_string();
        let f = FilterList::new(1, &[entry.clone(), entry], Some(VOL_ALIAS)).unwrap();
        assert_eq!(f.entry_count(), 1);
    }

    #[test]
    fn fuse_destroy_is_terminal_and_fires_the_owner_hook() {
        use std::sync::atomic::AtomicUsize;

        let dir = temp_dir("destroy-terminal");
        let fs = crate::passthrough::PassthroughFs::new(crate::passthrough::Config {
            root_dir: dir.to_str().unwrap().into(),
            ..Default::default()
        })
        .unwrap();
        let mut server = Server::new(fs, &[], None).unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        server.set_destroy_hook(Arc::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
        }));

        assert!(!server.destroyed.load(Ordering::Acquire));
        server.destroy();
        assert!(server.destroyed.load(Ordering::Acquire));
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }
}
