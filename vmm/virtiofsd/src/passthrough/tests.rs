mod handle_cap_tests {
    use super::super::*;
    use std::os::unix::io::FromRawFd;

    fn open_null() -> File {
        let fd = unsafe { libc::open(b"/dev/null\0".as_ptr() as *const libc::c_char, libc::O_PATH | libc::O_CLOEXEC) };
        assert!(fd >= 0, "open /dev/null");
        unsafe { File::from_raw_fd(fd) }
    }

    /// pin: the handle table refuses past MAX_OPEN_HANDLES with
    /// EMFILE instead of growing the SHARED sandvmm fd table unboundedly
    /// (probe P8: 5000 unbalanced opendirs -> 5008 process fds). The guard
    /// is a pure length predicate; the table is filled here with Arc clones
    /// of ONE real handle (fd count irrelevant to the predicate). RED with
    /// the cap check removed.
    #[test]
    fn test_handle_table_cap() {
        let fs = PassthroughFs::new(Config {
            root_dir: std::env::temp_dir().to_string_lossy().into_owned(),
            ..Default::default()
        })
        .expect("PassthroughFs::new");

        let shared = Arc::new(HandleData {
            inode: 2,
            file: HandleDataFile::File(RwLock::new(open_null())),
            migration_info: HandleMigrationInfo::new(0),
        });
        {
            let mut handles = fs.handles.write().unwrap();
            for i in 0..MAX_OPEN_HANDLES {
                handles.insert(i as u64, Arc::clone(&shared));
            }
        }

        // At the cap: refuse with EMFILE.
        let epoch = fs.current_handles_epoch();
        let err = fs
            .insert_handle(
                MAX_OPEN_HANDLES as u64 + 1,
                HandleData {
                    inode: 2,
                    file: HandleDataFile::File(RwLock::new(open_null())),
                    migration_info: HandleMigrationInfo::new(0),
                },
                epoch,
            )
            .expect_err("at-cap insert must refuse");
        assert_eq!(err.raw_os_error(), Some(libc::EMFILE));

        // Below the cap: accept (remove one, insert succeeds).
        fs.handles.write().unwrap().remove(&0);
        fs.insert_handle(
            7,
            HandleData {
                inode: 2,
                file: HandleDataFile::File(RwLock::new(open_null())),
                migration_info: HandleMigrationInfo::new(0),
            },
            epoch,
        )
        .expect("below-cap insert must succeed");
    }

    /// The xattr buffer clamp: guest sizes beyond 128 KiB must not drive a
    /// proportional allocation; the count-only query (0) stays 0.
    #[test]
    fn test_xattr_buf_len_clamps_guest_size() {
        assert_eq!(PassthroughFs::xattr_buf_len(0), 0);
        assert_eq!(PassthroughFs::xattr_buf_len(64 * 1024), 64 * 1024);
        assert_eq!(PassthroughFs::xattr_buf_len(u32::MAX), PassthroughFs::MAX_XATTR_BUF);
        assert_eq!(PassthroughFs::MAX_XATTR_BUF, 128 * 1024);
    }

    fn test_inode_data(inode: u64, ino: u64) -> InodeData {
        InodeData {
            inode,
            file_or_handle: FileOrHandle::File(open_null()),
            refcount: AtomicU64::new(0),
            ids: InodeIds {
                ino,
                dev: 1,
                mnt_id: 1,
            },
            mode: libc::S_IFREG | 0o644,
            migration_info: Mutex::new(None),
        }
    }

    /// A metadata write aimed at a symlink inode must be refused BEFORE any
    /// /proc/self/fd path form is used: those forms cannot carry O_NOFOLLOW,
    /// so a tenant-planted link would redirect chmod/chown/utimens to its host
    /// target.
    #[test]
    fn setattr_refuses_a_symlink_inode() {
        let fs = PassthroughFs::new(Config {
            root_dir: std::env::temp_dir().to_string_lossy().into_owned(),
            ..Default::default()
        })
        .expect("PassthroughFs::new");
        let mut data = test_inode_data(42, 4242);
        data.mode = libc::S_IFLNK | 0o777;
        fs.inodes.new_inode(data).expect("insert symlink inode");

        let mut st: libc::stat64 = unsafe { std::mem::zeroed() };
        st.st_mode = 0o777;
        let err = fs
            .setattr(
                Context {
                    uid: 0,
                    gid: 0,
                    pid: 1,
                },
                42,
                st,
                None,
                SetattrValid::MODE,
            )
            .expect_err("symlink setattr accepted");
        assert_eq!(err.raw_os_error(), Some(libc::EOPNOTSUPP));
    }

    /// The friendly-bit exception is EXACTLY ownership + timestamps. Every
    /// other setattr bit on a symlink — mode, size, ctime, kill-suid — keeps
    /// the refusal, including a mixed request that also carries a friendly
    /// bit. Pins the bitmask boundary the dpkg exception depends on.
    #[test]
    fn setattr_refuses_every_non_friendly_bit_on_a_symlink() {
        let fs = PassthroughFs::new(Config {
            root_dir: std::env::temp_dir().to_string_lossy().into_owned(),
            ..Default::default()
        })
        .expect("PassthroughFs::new");
        let mut data = test_inode_data(43, 4343);
        data.mode = libc::S_IFLNK | 0o777;
        fs.inodes.new_inode(data).expect("insert symlink inode");

        for valid in [
            SetattrValid::MODE,
            SetattrValid::SIZE,
            SetattrValid::CTIME,
            SetattrValid::KILL_SUIDGID,
            SetattrValid::UID | SetattrValid::MODE,
            SetattrValid::GID | SetattrValid::SIZE,
        ] {
            let mut st: libc::stat64 = unsafe { std::mem::zeroed() };
            st.st_mode = 0o777;
            let err = fs
                .setattr(
                    Context {
                        uid: 0,
                        gid: 0,
                        pid: 1,
                    },
                    43,
                    st,
                    None,
                    valid,
                )
                .expect_err("symlink setattr accepted a non-friendly bit");
            assert_eq!(
                err.raw_os_error(),
                Some(libc::EOPNOTSUPP),
                "valid bits 0x{:x}",
                valid.bits()
            );
        }
    }

    /// dpkg restores the ownership of the symlinks it unpacks (lchown). That
    /// must be served through the link's own O_PATH FD and never reach the
    /// target — the property the broad symlink refusal exists to protect.
    #[test]
    fn setattr_ownership_on_a_symlink_never_reaches_the_target() {
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::io::FromRawFd;

        let dir = std::env::temp_dir().join(format!(
            "sandswap_setattr_symlink_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let target = dir.join("t");
        std::fs::write(&target, b"x").expect("write target");
        let link = dir.join("l");
        std::os::unix::fs::symlink("t", &link).expect("symlink");
        let target_before = std::fs::metadata(&target).expect("stat target");

        let fs = PassthroughFs::new(Config {
            root_dir: std::env::temp_dir().to_string_lossy().into_owned(),
            ..Default::default()
        })
        .expect("PassthroughFs::new");
        // O_PATH | O_NOFOLLOW: the FD refers to the LINK itself, as every
        // inode FD in this daemon does.
        let c = std::ffi::CString::new(link.to_str().unwrap()).unwrap();
        let fd = unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        assert!(fd >= 0, "O_PATH open of the symlink failed");
        let file = unsafe { std::fs::File::from_raw_fd(fd) };
        let mut data = test_inode_data(44, 4444);
        data.mode = libc::S_IFLNK | 0o777;
        data.file_or_handle = FileOrHandle::File(file);
        fs.inodes.new_inode(data).expect("insert symlink inode");

        let mut st: libc::stat64 = unsafe { std::mem::zeroed() };
        st.st_uid = 0;
        st.st_gid = 0;
        fs.setattr(
            Context {
                uid: 0,
                gid: 0,
                pid: 1,
            },
            44,
            st,
            None,
            SetattrValid::UID | SetattrValid::GID,
        )
        .expect("ownership setattr on a symlink must be served, not refused");

        // dpkg also restores timestamps on the links it unpacks.
        let mut stt: libc::stat64 = unsafe { std::mem::zeroed() };
        stt.st_atime = 1_000_000_000;
        stt.st_atime_nsec = 0;
        stt.st_mtime = 1_000_000_000;
        stt.st_mtime_nsec = 0;
        fs.setattr(
            Context {
                uid: 0,
                gid: 0,
                pid: 1,
            },
            44,
            stt,
            None,
            SetattrValid::ATIME | SetattrValid::MTIME,
        )
        .expect("timestamp setattr on a symlink must be served, not refused");

        let target_after = std::fs::metadata(&target).expect("stat target after");
        assert_eq!(
            (
                target_after.uid(),
                target_after.gid(),
                target_after.mtime(),
                target_after.atime(),
            ),
            (
                target_before.uid(),
                target_before.gid(),
                target_before.mtime(),
                target_before.atime(),
            ),
            "the symlink's target must never be touched by the link's setattr"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A mode change on a template-inherited file (the daemon is not its
    /// owner) is advisory: dpkg restores the archive's 0755 before running a
    /// maintainer script. Only EPERM is advisory; EROFS (the overlay-mode
    /// read-only rootfs) and any other errno must propagate.
    #[test]
    fn mode_change_is_advisory_only_on_eperm() {
        let eperm = std::io::Error::from_raw_os_error(libc::EPERM);
        assert!(mode_change_is_advisory(&eperm));
        let erofs = std::io::Error::from_raw_os_error(libc::EROFS);
        assert!(!mode_change_is_advisory(&erofs), "read-only must stay read-only");
        let eacces = std::io::Error::from_raw_os_error(libc::EACCES);
        assert!(!mode_change_is_advisory(&eacces));
        let ebadf = std::io::Error::from_raw_os_error(libc::EBADF);
        assert!(!mode_change_is_advisory(&ebadf));
    }

    /// A chown to the ownership the guest is SHOWN (0:0, see
    /// present_guest_ownership) that fails with EPERM is the presentation
    /// split, not a denial: translate it to success so package managers that
    /// unconditionally restore archive ownership (dpkg-deb's tar
    /// --same-owner, apk) work in a flat sandbox. Everything else — a real
    /// change to another uid/gid, and ANY other errno (EROFS from the
    /// overlay-mode read-only rootfs above all) — must propagate.
    #[test]
    fn presented_ownership_eperm_is_a_noop_only_for_zero() {
        let eperm = std::io::Error::from_raw_os_error(libc::EPERM);
        assert!(presented_ownership_noop(0, 0, &eperm));
        assert!(presented_ownership_noop(u32::MAX, u32::MAX, &eperm));
        assert!(presented_ownership_noop(0, u32::MAX, &eperm));
        assert!(presented_ownership_noop(u32::MAX, 0, &eperm));

        assert!(
            !presented_ownership_noop(1, 1, &eperm),
            "a real ownership change must keep failing"
        );
        assert!(!presented_ownership_noop(0, 33, &eperm));
        assert!(!presented_ownership_noop(12345, 0, &eperm));

        let erofs = std::io::Error::from_raw_os_error(libc::EROFS);
        assert!(
            !presented_ownership_noop(0, 0, &erofs),
            "the overlay-mode read-only rootfs must keep answering EROFS"
        );
        let eacces = std::io::Error::from_raw_os_error(libc::EACCES);
        assert!(!presented_ownership_noop(0, 0, &eacces));
    }

    /// Both revocation paths must clear the nodeid→path migration filter:
    /// a surviving entry carries the previous tenant's paths across a switch
    /// and into a later serialization.
    #[test]
    fn revoke_and_destroy_clear_the_migration_filter() {
        let fs = PassthroughFs::new(Config {
            root_dir: std::env::temp_dir().to_string_lossy().into_owned(),
            ..Default::default()
        })
        .expect("PassthroughFs::new");

        fs.filter
            .write()
            .unwrap()
            .insert(7, ("old".into(), "tenant".into()));
        fs.revoke_agent_state().unwrap();
        assert!(
            fs.filter.read().unwrap().is_empty(),
            "revoke_agent_state must clear the filter map"
        );

        fs.filter
            .write()
            .unwrap()
            .insert(8, ("old".into(), "tenant".into()));
        fs.destroy();
        assert!(
            fs.filter.read().unwrap().is_empty(),
            "destroy must clear the filter map"
        );
    }

    /// closure: a lookup that STARTED before `vm.set-fs` must not be
    /// able to re-insert the previous tenant's inode after the revoke. The
    /// insertion carries the epoch captured at request entry; revoke bumps
    /// the epoch under the same lock, so the stale insert answers ESTALE.
    /// RED with the epoch check removed (the inode would be re-inserted and
    /// reachable by nodeid on the next tenant's session).
    #[test]
    fn test_revoke_epoch_refuses_stale_inode_insert() {
        let fs = PassthroughFs::new(Config {
            root_dir: std::env::temp_dir().to_string_lossy().into_owned(),
            ..Default::default()
        })
        .expect("PassthroughFs::new");
        let stale_epoch = fs.inodes.current_epoch();
        fs.revoke_agent_state().unwrap();
        let err = fs
            .inodes
            .get_or_insert(test_inode_data(2, 424242), stale_epoch)
            .err()
            .expect("insert with the pre-revoke epoch must be refused");
        assert_eq!(
            err.raw_os_error(),
            Some(libc::ESTALE),
            "the refusal must be ESTALE (a revoked inode), got {err:?}"
        );
        // The post-revoke epoch inserts normally.
        let fresh = fs.inodes.current_epoch();
        assert!(fresh > stale_epoch);
        fs.inodes
            .get_or_insert(test_inode_data(2, 424242), fresh)
            .expect("a request started after the revoke inserts");
    }

    /// Same property for the HANDLE table: an OPEN that began before the
    /// revoke must not leave a handle to the old tenant's inode alive.
    #[test]
    fn test_revoke_epoch_refuses_stale_handle_insert() {
        let fs = PassthroughFs::new(Config {
            root_dir: std::env::temp_dir().to_string_lossy().into_owned(),
            ..Default::default()
        })
        .expect("PassthroughFs::new");
        let stale_epoch = fs.current_handles_epoch();
        fs.revoke_agent_state().unwrap();
        let err = fs
            .insert_handle(
                1,
                HandleData {
                    inode: 2,
                    file: HandleDataFile::File(RwLock::new(open_null())),
                    migration_info: HandleMigrationInfo::new(0),
                },
                stale_epoch,
            )
            .expect_err("stale handle insert must be refused");
        assert_eq!(err.raw_os_error(), Some(libc::ESTALE));
        let fresh = fs.current_handles_epoch();
        assert!(fresh > stale_epoch);
        fs.insert_handle(
            1,
            HandleData {
                inode: 2,
                file: HandleDataFile::File(RwLock::new(open_null())),
                migration_info: HandleMigrationInfo::new(0),
            },
            fresh,
        )
        .expect("a handle opened after the revoke inserts");
    }

    /// ACL blocking matches the exact kernel-honored names, not their
    /// prefixes: the old starts_with form refused unrelated xattrs such as
    /// "system.posix_acl" while letting longer lookalikes through.
    #[test]
    fn test_block_xattr_matches_exact_names_only() {
        let fs = PassthroughFs::new(Config {
            root_dir: std::env::temp_dir().to_string_lossy().into_owned(),
            ..Default::default()
        })
        .expect("PassthroughFs::new");
        assert!(fs.block_xattr(b"system.posix_acl_access"));
        assert!(fs.block_xattr(b"system.posix_acl_default"));
        assert!(!fs.block_xattr(b"system.posix_acl"));
        assert!(!fs.block_xattr(b"system.posix_acl_access2"));
        assert!(!fs.block_xattr(b"user.foo"));
    }

    /// The share root must FAIL CLOSED when a lookup carries no allow-list
    /// decision: the old fall-through resolved the name against the real
    /// share root (the one unfiltered window in the daemon). Only "." and
    /// ".." — the names readdirplus legitimately passes with no f_info —
    /// may take the unfiltered path. RED with the guard removed (the sibling
    /// entry resolves).
    #[test]
    fn test_root_lookup_without_allow_decision_fails_closed() {
        let dir = std::env::temp_dir().join(format!(
            "virtiofsd_rootlookup_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("sibling"), b"x").unwrap();
        let fs = PassthroughFs::new(Config {
            root_dir: dir.to_string_lossy().into_owned(),
            ..Default::default()
        })
        .expect("PassthroughFs::new");
        fs.init(FsOptions::empty()).expect("init inserts the root inode");

        let c_sibling = std::ffi::CStr::from_bytes_with_nul(b"sibling\0").unwrap();
        let err = fs
            .do_lookup(ROOT_ID, c_sibling, None)
            .err()
            .expect("a root lookup with no allow decision must not resolve the real entry");
        assert_eq!(err.raw_os_error(), Some(libc::ENOENT));

        // "." and ".." are refused too: the readdirplus path builds dot
        // entries synthetically and never calls lookup, while a real ".."
        // lookup at the root would open the PARENT of the host volumes root.
        for dot in [b".\0".as_slice(), b"..\0".as_slice()] {
            let c_dot = std::ffi::CStr::from_bytes_with_nul(dot).unwrap();
            let err = fs
                .do_lookup(ROOT_ID, c_dot, None)
                .err()
                .expect("a dot lookup at the share root must fail closed");
            assert_eq!(err.raw_os_error(), Some(libc::ENOENT));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The inode table has a hard cap like the handle table: a guest that
    /// never sends FORGET must hit EMFILE instead of pinning an O_PATH fd
    /// per lookup without bound.
    #[test]
    fn test_inode_table_cap() {
        let fs = PassthroughFs::new(Config {
            root_dir: std::env::temp_dir().to_string_lossy().into_owned(),
            ..Default::default()
        })
        .expect("PassthroughFs::new");
        // A freshly constructed (not yet INIT'ed) store is empty; cap 0 refuses
        // the first insertion.
        fs.inodes.set_inode_cap_for_test(0);
        let err = fs
            .inodes
            .get_or_insert(test_inode_data(2, 515151), fs.inodes.current_epoch())
            .err()
            .expect("at-cap insert must refuse");
        assert_eq!(err.raw_os_error(), Some(libc::EMFILE));
        fs.inodes.set_inode_cap_for_test(1);
        fs.inodes
            .get_or_insert(test_inode_data(2, 515151), fs.inodes.current_epoch())
            .expect("below-cap insert succeeds");
    }
}

/// Security regression pins for the virtiofs request path .
mod security_tests {
    use super::super::*;
    use crate::file_traits::FileReadWriteAtVolatile;
    use vm_memory::bitmap::AtomicBitmap;
    use vm_memory::{GuestAddress, GuestMemory, GuestMemoryMmap};

    /// The FUSE WriteIn.offset is guest-controlled. A value that does
    /// not fit i64 used to panic (`try_into().unwrap()`), and a worker panic
    /// exits the whole VMM. It must be refused as EINVAL.
    #[test]
    fn write_offset_beyond_i64_is_einval_not_a_panic() {
        let mem = GuestMemoryMmap::<AtomicBitmap>::from_ranges(&[(GuestAddress(0x0), 0x1000)])
            .expect("guest memory");
        // Fully qualified: the module graph carries more than one vm-memory
        // version, so name the trait that belongs to this crate's
        // GuestMemoryMmap explicitly.
        let vs = GuestMemory::get_slice(&mem, GuestAddress(0x100), 16).expect("slice");
        let path = std::env::temp_dir().join(format!(
            "sandswap-virtiofsd-offset-{}-{}",
            std::process::id(),
            std::line!()
        ));
        let file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&path)
            .expect("temp file");
        let err = file
            .write_vectored_at_volatile(&[vs], u64::MAX, None)
            .expect_err("a huge offset must be refused, not panic");
        assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
        let _ = std::fs::remove_file(&path);
    }

    /// The process-wide fchdir scopes used by the xattr paths must be
    /// mutually exclusive (two interleaved scopes can resolve one thread's
    /// relative proc-fd path against the other's restored CWD).
    #[test]
    fn xattr_cwd_scopes_are_serialized() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static ACTIVE: AtomicUsize = AtomicUsize::new(0);
        static MAX: AtomicUsize = AtomicUsize::new(0);

        let mut handles = Vec::new();
        for _ in 0..8 {
            handles.push(std::thread::spawn(|| {
                for _ in 0..200 {
                    let _guard = xattr_cwd_lock();
                    let now = ACTIVE.fetch_add(1, Ordering::SeqCst) + 1;
                    MAX.fetch_max(now, Ordering::SeqCst);
                    std::thread::yield_now();
                    ACTIVE.fetch_sub(1, Ordering::SeqCst);
                }
            }));
        }
        for h in handles {
            h.join().expect("scope thread");
        }
        assert_eq!(
            MAX.load(Ordering::SeqCst),
            1,
            "two xattr fchdir scopes overlapped"
        );
    }
}

mod access_check_tests {
    use super::super::*;

    fn st(uid: u32, gid: u32, mode: u32) -> libc::stat64 {
        let mut st: libc::stat64 = unsafe { std::mem::zeroed() };
        st.st_uid = uid;
        st.st_gid = gid;
        st.st_mode = mode;
        st
    }

    fn ctx(uid: u32, gid: u32) -> Context {
        Context {
            uid,
            gid,
            pid: 1,
        }
    }

    #[test]
    fn owner_without_mode_bit_is_denied() {
        // The exact property that report claimed was missing: being the owner does NOT
        // bypass the class mode bit.
        let s = st(1000, 1000, 0o400);
        assert!(access_check(ctx(1000, 1000), libc::R_OK as u32, &s).is_ok());
        assert_eq!(
            access_check(ctx(1000, 1000), libc::W_OK as u32, &s)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EACCES)
        );
    }

    #[test]
    fn group_and_other_classes_apply() {
        let group_read = st(1000, 2000, 0o040);
        assert!(access_check(ctx(3000, 2000), libc::R_OK as u32, &group_read).is_ok());
        let other_read = st(1000, 2000, 0o004);
        assert!(access_check(ctx(3000, 3000), libc::R_OK as u32, &other_read).is_ok());
        let none = st(1000, 2000, 0o000);
        assert_eq!(
            access_check(ctx(3000, 3000), libc::R_OK as u32, &none)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EACCES)
        );
    }

    #[test]
    fn root_execute_requires_an_execute_bit() {
        let no_x = st(1000, 1000, 0o600);
        assert!(access_check(ctx(0, 0), libc::R_OK as u32, &no_x).is_ok());
        assert_eq!(
            access_check(ctx(0, 0), libc::X_OK as u32, &no_x)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EACCES)
        );
        let any_x = st(1000, 1000, 0o001);
        assert!(access_check(ctx(0, 0), libc::X_OK as u32, &any_x).is_ok());
    }
}

mod xattrmap_no_terminator_tests {
    use super::super::*;
    use std::convert::TryFrom;
    use std::ffi::CString;

    fn fs_with_map(map: &str) -> PassthroughFs {
        PassthroughFs::new(Config {
            xattr: true,
            xattrmap: Some(XattrMap::try_from(map).expect("map parses")),
            ..Default::default()
        })
        .expect("PassthroughFs::new")
    }

    /// A map with no catch-all must answer ENOTSUP for an unmatched client
    /// name instead of panicking the worker thread (in-process daemon: the
    /// panic takes down a VMM thread the guest can trigger at will).
    #[test]
    fn unmatched_client_name_is_enotsup_not_panic() {
        let fs = fs_with_map(":prefix:client:trusted.:user.virtiofs.:");
        let name = CString::new("user.unmapped").unwrap();
        let err = fs.map_client_xattrname(&name).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENOTSUP));
    }

    /// The same for the server-side list translation.
    #[test]
    fn unmatched_server_name_is_enotsup_not_panic() {
        let fs = fs_with_map(":prefix:client:trusted.:user.virtiofs.:");
        let mut names = Vec::new();
        names.extend_from_slice(b"user.other");
        names.push(0);
        let err = fs.map_server_xattrlist(names).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENOTSUP));
    }

    /// A well-formed map with its catch-all still translates normally.
    #[test]
    fn terminating_rule_still_maps() {
        let fs = fs_with_map(":prefix:client:trusted.:user.virtiofs.: :ok:all:::");
        let name = CString::new("user.plain").unwrap();
        assert_eq!(
            fs.map_client_xattrname(&name).unwrap().to_bytes(),
            b"user.plain"
        );
    }
}
