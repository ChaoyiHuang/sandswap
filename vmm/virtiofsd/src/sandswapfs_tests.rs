use super::*;
use std::os::unix::fs::{symlink, MetadataExt};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);
fn tmpdir() -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "sandswapfs-test-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn fixture() -> (PathBuf, Overlay) {
    let vol = tmpdir();
    let lower = vol.join("rootfs");
    std::fs::create_dir_all(lower.join("etc")).unwrap();
    std::fs::create_dir_all(lower.join("usr/bin")).unwrap();
    std::fs::create_dir_all(lower.join("usr/share/doc/base-files")).unwrap();
    std::fs::write(lower.join("etc/hosts"), b"127.0.0.1 localhost\n").unwrap();
    std::fs::write(lower.join("usr/bin/tool"), b"tool\n").unwrap();
    std::fs::write(lower.join("usr/share/doc/base-files/README"), b"base\n").unwrap();
    std::fs::set_permissions(
        lower.join("usr/bin/tool"),
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .unwrap();
    symlink("usr/bin", lower.join("bin")).unwrap();
    std::fs::write(vol.join(".template"), b"app:v1\n").unwrap();
    let upper = vol.join("rootfs-upper");
    std::fs::create_dir_all(&upper).unwrap();
    std::fs::write(upper.join(".sandswap-template"), b"app:v1\n").unwrap();
    std::fs::create_dir_all(vol.join("workspace")).unwrap();
    std::fs::create_dir_all(vol.join("home")).unwrap();
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    (vol, ov)
}

fn lookup(ov: &mut Overlay, parent: u64, name: &[u8]) -> io::Result<Entry> {
    ov.lookup(parent, name)
}

fn root_lookup(ov: &mut Overlay, name: &[u8]) -> io::Result<Entry> {
    let root = ov.root_id;
    lookup(ov, root, name)
}

fn prepared_for_test(vol: &Path) -> std::sync::Arc<PreparedOverlay> {
    let ov = Overlay::from_volume_dir(vol).unwrap();
    std::sync::Arc::new(PreparedOverlay {
        volume_dir: vol.to_path_buf(),
        template_ref: ov.template_ref.clone(),
        overlay: Mutex::new(Some(ov)),
    })
}

fn file_of(ov: &Overlay, h: u64) -> &File {
    match ov.handles.get(&h).unwrap() {
        OHandle::File { file, .. } => file,
        _ => panic!("not a file handle"),
    }
}

fn read_file(f: &File) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let mut off: libc::off_t = 0;
    loop {
        let n = unsafe {
            libc::pread(
                f.as_raw_fd(),
                buf.as_mut_ptr() as *mut _,
                buf.len(),
                off,
            )
        };
        assert!(n >= 0);
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n as usize]);
        off += n as libc::off_t;
    }
    out
}

#[test]
fn lookup_and_read_lower_file() {
    let (_vol, mut ov) = fixture();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    assert_eq!(etc.attr.st_mode & libc::S_IFMT, libc::S_IFDIR);
    let hosts = lookup(&mut ov, etc.inode, b"hosts").unwrap();
    assert_eq!(hosts.attr.st_uid, 0);
    assert_eq!(hosts.attr.st_gid, 0);
    assert_eq!(hosts.attr.st_dev, VIRTUAL_DEV);
    let (h, _) = ov.open_file(hosts.inode, libc::O_RDONLY as u32).unwrap();
    assert_eq!(read_file(file_of(&ov, h.unwrap())), b"127.0.0.1 localhost\n");
}

#[test]
fn copy_up_preserves_data_and_publishes_upper() {
    let (vol, mut ov) = fixture();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let hosts = lookup(&mut ov, etc.inode, b"hosts").unwrap();
    let (h, _) = ov.open_file(hosts.inode, libc::O_RDWR as u32).unwrap();
    let h = h.unwrap();
    let upper = vol.join("rootfs-upper/etc/hosts");
    assert_eq!(std::fs::read(&upper).unwrap(), b"127.0.0.1 localhost\n");
    assert!(std::fs::metadata(&upper).unwrap().mode() & 0o600 != 0);
    // The guest's write lands in the upper, not the lower.
    let f = file_of(&ov, h);
    let n = unsafe {
        libc::pwrite(
            f.as_raw_fd(),
            b"10.0.0.1 localhost\n".as_ptr() as *const _,
            19,
            0,
        )
    };
    assert_eq!(n, 19);
    assert_ne!(
        std::fs::read(vol.join("rootfs/etc/hosts")).unwrap(),
        b"10.0.0.1 localhost\n"
    );
    assert!(ov.inode(hosts.inode).unwrap().in_upper);
}

#[test]
fn unlink_lower_creates_whiteout_and_hides_entry() {
    let (vol, mut ov) = fixture();
    let usr = root_lookup(&mut ov, b"usr").unwrap();
    let bin = lookup(&mut ov, usr.inode, b"bin").unwrap();
    let tool = lookup(&mut ov, bin.inode, b"tool").unwrap();
    assert!(tool.attr.st_ino > 0);
    ov.unlink(bin.inode, b"tool").unwrap();
    assert!(vol.join("rootfs-upper/usr/bin/.wh.tool").exists());
    assert!(lookup(&mut ov, bin.inode, b"tool").is_err());
    let h = ov.opendir(bin.inode).unwrap();
    let names: Vec<String> = ov
        .readdir(h, 0)
        .unwrap()
        .entries
        .iter()
        .map(|e| e.name.to_string_lossy().to_string())
        .collect();
    assert!(!names.contains(&"tool".to_string()), "{names:?}");
}

#[test]
fn delete_recreate_directory_is_opaque() {
    let (_vol, mut ov) = fixture();
    let usr = root_lookup(&mut ov, b"usr").unwrap();
    let share = lookup(&mut ov, usr.inode, b"share").unwrap();
    let doc = lookup(&mut ov, share.inode, b"doc").unwrap();
    assert_eq!(
        ov.rmdir(share.inode, b"doc").unwrap_err().raw_os_error(),
        Some(libc::ENOTEMPTY)
    );
    let base = lookup(&mut ov, doc.inode, b"base-files").unwrap();
    ov.unlink(base.inode, b"README").unwrap();
    ov.rmdir(doc.inode, b"base-files").unwrap();
    ov.rmdir(share.inode, b"doc").unwrap();
    let doc = ov.mkdir(share.inode, b"doc", 0o755, 0, 0, 0).unwrap();
    assert!(lookup(&mut ov, doc.inode, b"base-files").is_err());
    assert!(!ov.exists_merged(b"usr/share/doc", b"base-files").unwrap());
    let (created, _h, _) = ov
        .create(
            doc.inode,
            b"base-files",
            0o644,
            libc::O_WRONLY as u32,
            0,
            0,
            0,
        )
        .unwrap();
    assert_eq!(created.attr.st_mode & libc::S_IFMT, libc::S_IFREG);
    let h = ov.opendir(doc.inode).unwrap();
    let names: Vec<String> = ov
        .readdir(h, 0)
        .unwrap()
        .entries
        .iter()
        .map(|e| e.name.to_string_lossy().to_string())
        .collect();
    assert!(names.contains(&"base-files".to_string()), "{names:?}");
}

#[test]
fn rmdir_refuses_nonempty_merged_directory() {
    let (vol, mut ov) = fixture();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let dir = ov.mkdir(etc.inode, b"d", 0o755, 0, 0, 0).unwrap();
    ov.create(
        dir.inode,
        b"f",
        0o644,
        libc::O_WRONLY as u32,
        0,
        0,
        0,
    )
    .unwrap();
    assert_eq!(
        ov.rmdir(etc.inode, b"d").unwrap_err().raw_os_error(),
        Some(libc::ENOTEMPTY)
    );
    ov.unlink(dir.inode, b"f").unwrap();
    ov.rmdir(etc.inode, b"d").unwrap();
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn directory_copy_up_and_rename_preserve_mode_overrides() {
    let (vol, mut ov) = fixture();
    // ensure_upper_dir must not overwrite a directory chmod done while it was
    // lower-only.
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    ov.record_override(b"etc", |o| o.mode = Some(0o700))
        .unwrap();
    ov.create(etc.inode, b"newfile", 0o644, libc::O_WRONLY as u32, 0, 0, 0)
        .unwrap();
    assert_eq!(
        ov.overrides
            .get(b"etc".as_slice())
            .unwrap()
            .and_then(|o| o.mode),
        Some(0o700)
    );
    // Directory copy-up records the virtual lower mode instead of exposing the
    // host group/setgid mode.
    let lower_doc_mode = std::fs::metadata(vol.join("rootfs/usr/share/doc"))
        .unwrap()
        .mode() as u32
        & 0o7777;
    ov.ensure_upper_for_rel(b"usr/share/doc").unwrap();
    assert_eq!(
        ov.overrides
            .get(b"usr/share/doc".as_slice())
            .unwrap()
            .and_then(|o| o.mode),
        Some(lower_doc_mode)
    );
    // Renaming a lower-only directory must not overwrite its moved mode
    // override with the lower template mode.
    ov.record_override(b"usr/share/doc", |o| o.mode = Some(0o700))
        .unwrap();
    let usr = root_lookup(&mut ov, b"usr").unwrap();
    let share = lookup(&mut ov, usr.inode, b"share").unwrap();
    ov.rename(share.inode, b"doc", share.inode, b"doc2", 0)
        .unwrap();
    assert!(!ov
        .overrides
        .get(b"usr/share/doc".as_slice())
        .unwrap()
        .is_some());
    assert_eq!(
        ov.overrides
            .get(b"usr/share/doc2".as_slice())
            .unwrap()
            .and_then(|o| o.mode),
        Some(0o700)
    );
    drop(ov);
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(
        ov.overrides
            .get(b"usr/share/doc2".as_slice())
            .unwrap()
            .and_then(|o| o.mode),
        Some(0o700)
    );
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn rename_lower_file_whiteouts_old_name() {
    let (vol, mut ov) = fixture();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    lookup(&mut ov, etc.inode, b"hosts").unwrap();
    ov.rename(etc.inode, b"hosts", etc.inode, b"hosts2", 0)
        .unwrap();
    assert!(vol.join("rootfs-upper/etc/hosts2").exists());
    assert!(vol.join("rootfs-upper/etc/.wh.hosts").exists());
    assert!(lookup(&mut ov, etc.inode, b"hosts").is_err());
    let hosts2 = lookup(&mut ov, etc.inode, b"hosts2").unwrap();
    assert_eq!(hosts2.attr.st_mode & libc::S_IFMT, libc::S_IFREG);
}

#[test]
fn rename_lower_dir_redirects_children_without_copying() {
    let (vol, mut ov) = fixture();
    let usr = root_lookup(&mut ov, b"usr").unwrap();
    let share = lookup(&mut ov, usr.inode, b"share").unwrap();
    let doc = lookup(&mut ov, share.inode, b"doc").unwrap();
    let base = lookup(&mut ov, doc.inode, b"base-files").unwrap();
    assert_eq!(base.attr.st_mode & libc::S_IFMT, libc::S_IFDIR);

    // Renaming a lower-only directory creates an empty upper directory
    // plus a redirect; the lower subtree is not copied.
    ov.rename(doc.inode, b"base-files", doc.inode, b"moved", 0)
        .unwrap();
    let moved_upper = vol.join("rootfs-upper/usr/share/doc/moved");
    assert!(moved_upper.is_dir());
    assert!(
        !moved_upper.join("README").exists(),
        "redirect must not copy lower children into upper"
    );
    assert!(vol.join("rootfs-upper/usr/share/doc/.wh.base-files").exists());
    assert!(lookup(&mut ov, doc.inode, b"base-files").is_err());

    let moved = lookup(&mut ov, doc.inode, b"moved").unwrap();
    let readme = lookup(&mut ov, moved.inode, b"README").unwrap();
    let (h, _) = ov
        .open_file(readme.inode, libc::O_RDONLY as u32)
        .unwrap();
    assert_eq!(read_file(file_of(&ov, h.unwrap())), b"base\n");
    let dh = ov.opendir(moved.inode).unwrap();
    let names: Vec<String> = ov
        .readdir(dh, 0)
        .unwrap()
        .entries
        .iter()
        .map(|e| e.name.to_string_lossy().to_string())
        .collect();
    assert!(names.contains(&"README".to_string()), "{names:?}");

    // New upper children land at the logical path; lower children still
    // come through the redirect, and the redirect survives reload.
    ov.create(
        moved.inode,
        b"new.txt",
        0o644,
        libc::O_WRONLY as u32,
        0,
        0,
        0,
    )
    .unwrap();
    assert!(moved_upper.join("new.txt").exists());
    drop(ov);
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    let usr = root_lookup(&mut ov, b"usr").unwrap();
    let share = lookup(&mut ov, usr.inode, b"share").unwrap();
    let doc = lookup(&mut ov, share.inode, b"doc").unwrap();
    let moved = lookup(&mut ov, doc.inode, b"moved").unwrap();
    let readme = lookup(&mut ov, moved.inode, b"README").unwrap();
    let (h, _) = ov
        .open_file(readme.inode, libc::O_RDONLY as u32)
        .unwrap();
    assert_eq!(read_file(file_of(&ov, h.unwrap())), b"base\n");
    lookup(&mut ov, moved.inode, b"new.txt").unwrap();

    // Renaming the redirected directory again moves the redirect and the
    // upper child together.
    ov.rename(doc.inode, b"moved", doc.inode, b"again", 0)
        .unwrap();
    let again = lookup(&mut ov, doc.inode, b"again").unwrap();
    lookup(&mut ov, again.inode, b"README").unwrap();
    lookup(&mut ov, again.inode, b"new.txt").unwrap();
    assert!(lookup(&mut ov, doc.inode, b"moved").is_err());
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn rename_merged_dir_keeps_upper_and_lower_children() {
    let (vol, mut ov) = fixture();
    let usr = root_lookup(&mut ov, b"usr").unwrap();
    let share = lookup(&mut ov, usr.inode, b"share").unwrap();
    let doc = lookup(&mut ov, share.inode, b"doc").unwrap();
    let base = lookup(&mut ov, doc.inode, b"base-files").unwrap();
    // Materialize an upper child inside the lower-backed directory so the
    // rename takes the upper+lower branch.
    ov.create(
        base.inode,
        b"upper.txt",
        0o644,
        libc::O_WRONLY as u32,
        0,
        0,
        0,
    )
    .unwrap();
    ov.rename(doc.inode, b"base-files", doc.inode, b"merged", 0)
        .unwrap();
    assert!(vol.join("rootfs-upper/usr/share/doc/merged/upper.txt").exists());
    assert!(lookup(&mut ov, doc.inode, b"base-files").is_err());
    let merged = lookup(&mut ov, doc.inode, b"merged").unwrap();
    let upper = lookup(&mut ov, merged.inode, b"upper.txt").unwrap();
    assert_eq!(upper.attr.st_mode & 0o7777, 0o644);
    let readme = lookup(&mut ov, merged.inode, b"README").unwrap();
    let (h, _) = ov
        .open_file(readme.inode, libc::O_RDONLY as u32)
        .unwrap();
    assert_eq!(read_file(file_of(&ov, h.unwrap())), b"base\n");
    drop(ov);
    // The moved override and redirect both survive reload.
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    let usr = root_lookup(&mut ov, b"usr").unwrap();
    let share = lookup(&mut ov, usr.inode, b"share").unwrap();
    let doc = lookup(&mut ov, share.inode, b"doc").unwrap();
    let merged = lookup(&mut ov, doc.inode, b"merged").unwrap();
    let upper = lookup(&mut ov, merged.inode, b"upper.txt").unwrap();
    assert_eq!(upper.attr.st_mode & 0o7777, 0o644);
    lookup(&mut ov, merged.inode, b"README").unwrap();
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn invalid_redirect_metadata_is_rejected() {
    let (vol, _ov) = fixture();
    let meta = vol.join("rootfs-upper/.sandswap-meta");
    let mut data = metadata::indexed_header(0, 0, &[]).to_vec();
    data.extend_from_slice(&encode_meta_frame(&wal_redirect(b"etc", b"../escape")));
    std::fs::write(&meta, data).unwrap();
    assert!(Overlay::from_volume_dir(&vol).is_err());
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn readlink_serves_lower_symlink() {
    let (_vol, mut ov) = fixture();
    let bin = root_lookup(&mut ov, b"bin").unwrap();
    assert_eq!(ov.readlink(bin.inode).unwrap(), b"usr/bin");
}

#[test]
fn stamp_mismatch_refuses_activation() {
    let vol = tmpdir();
    std::fs::create_dir_all(vol.join("rootfs")).unwrap();
    std::fs::create_dir_all(vol.join("rootfs-upper")).unwrap();
    std::fs::write(vol.join(".template"), b"app:v2\n").unwrap();
    std::fs::write(vol.join("rootfs-upper/.sandswap-template"), b"app:v1\n").unwrap();
    assert!(Overlay::from_volume_dir(&vol).is_err());
}

#[test]
fn internal_names_are_hidden() {
    let (_vol, mut ov) = fixture();
    assert!(root_lookup(&mut ov, b".sandswap-meta").is_err());
    assert!(root_lookup(&mut ov, b".wh.hosts").is_err());
    assert!(root_lookup(&mut ov, b".sandswap-template").is_err());
}

#[test]
fn volume_root_view_lists_only_exposed_entries() {
    let (vol, ov) = fixture();
    let names: Vec<String> = ov
        .dir_entries_for_volume()
        .unwrap()
        .iter()
        .map(|e| e.name.to_string_lossy().to_string())
        .collect();
    for want in [".", "..", "workspace", "home", "rootfs"] {
        assert!(names.contains(&want.to_string()), "{names:?}");
    }
    assert!(!names.contains(&"rootfs-upper".to_string()), "{names:?}");
    assert!(!names.contains(&".template".to_string()), "{names:?}");
    assert!(vol.join("rootfs-upper").exists());
}

#[test]
fn router_exposes_virtual_rootfs_and_hides_control_names() {
    let (vol, _ov) = fixture();
    let share = tmpdir();
    let cfg = crate::passthrough::Config {
        root_dir: share.to_string_lossy().to_string(),
        ..Default::default()
    };
    let inner = PassthroughFs::new(cfg).unwrap();
    let fs = SandswapFs::new(inner);
    let prepared = prepared_for_test(&vol);
    fs.install_overlay(prepared, &vol).unwrap();
    // Simulate the alias lookup that establishes the volume root; the
    // router's volume-root special cases do not touch the inner FS.
    fs.state.lock().unwrap().volume_root = Some(12345);
    let ctx = Context {
        uid: 0,
        gid: 0,
        pid: 0,
    };

    let n = Name::parse(b"rootfs\0").unwrap();
    let entry = fs.lookup(ctx, 12345, &n, None).unwrap();
    assert!(entry.inode & OVL_BIT != 0);
    assert_eq!(entry.attr.st_uid, 0);

    for control in [
        b"rootfs-upper\0".as_slice(),
        b".template\0",
        b".sandswap-meta\0",
        b".wh.hosts\0",
    ] {
        let n = Name::parse(control).unwrap();
        assert!(
            fs.lookup(ctx, 12345, &n, None).is_err(),
            "control {:?} must be hidden",
            control
        );
    }

    let (h, _) = fs.opendir(ctx, 12345, 0).unwrap();
    let h = h.unwrap();
    let mut it = fs.readdir(ctx, 12345, h, 4096, 0).unwrap();
    let mut names = Vec::new();
    while let Some(e) = it.next() {
        names.push(e.name.to_string_lossy().to_string());
    }
    assert!(names.contains(&"rootfs".to_string()), "{names:?}");
    assert!(!names.contains(&"rootfs-upper".to_string()), "{names:?}");
    assert!(!names.contains(&".template".to_string()), "{names:?}");
    fs.releasedir(ctx, 12345, 0, h).unwrap();

    fs.revoke_agent_state().unwrap();
    let st = fs.state.lock().unwrap();
    assert!(st.overlay.is_none());
    assert!(st.volume_root.is_none());
}

#[test]
fn activation_allocates_fresh_overlay_ids_and_handles() {
    let (vol, mut ov) = fixture();
    let root1 = ov.root_id;
    let usr1 = root_lookup(&mut ov, b"usr").unwrap();
    let bin1 = lookup(&mut ov, usr1.inode, b"bin").unwrap();
    let tool1 = lookup(&mut ov, bin1.inode, b"tool").unwrap();
    let (h1, _) = ov.open_file(tool1.inode, libc::O_RDONLY as u32).unwrap();
    let h1 = h1.unwrap();
    drop(ov);

    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_ne!(ov.root_id, root1, "overlay root nodeid must not be reused");
    assert_eq!(ov.root_id & OVL_BIT, OVL_BIT);
    let stale = ov.lookup(root1, b"etc").err().expect("stale parent must fail");
    assert_eq!(stale.raw_os_error(), Some(libc::ESTALE));
    let usr2 = root_lookup(&mut ov, b"usr").unwrap();
    assert_ne!(usr2.inode, usr1.inode);
    let bin2 = lookup(&mut ov, usr2.inode, b"bin").unwrap();
    let tool2 = lookup(&mut ov, bin2.inode, b"tool").unwrap();
    let (h2, _) = ov.open_file(tool2.inode, libc::O_RDONLY as u32).unwrap();
    assert_ne!(h2.unwrap(), h1, "overlay handles must not be reused");
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn statfs_is_synthetic_for_overlay_inodes() {
    let (vol, _ov) = fixture();
    let share = tmpdir();
    let cfg = crate::passthrough::Config {
        root_dir: share.to_string_lossy().to_string(),
        ..Default::default()
    };
    let inner = PassthroughFs::new(cfg).unwrap();
    let fs = SandswapFs::new(inner);
    fs.install_overlay(prepared_for_test(&vol), &vol).unwrap();
    let root_id = fs
        .state
        .lock()
        .unwrap()
        .overlay
        .as_ref()
        .unwrap()
        .root_id;
    let ctx = Context { uid: 0, gid: 0, pid: 0 };
    let sv = fs.statfs(ctx, root_id).unwrap();
    let want = synthetic_statfs();
    assert_eq!(sv.f_blocks, want.f_blocks);
    assert_eq!(sv.f_bfree, want.f_bfree);
    assert_eq!(sv.f_bavail, want.f_bavail);
    assert_eq!(sv.f_files, want.f_files);
    assert_eq!(sv.f_namemax, want.f_namemax);
    assert_eq!(
        fs.statfs(ctx, OVL_BIT | 0x1234).err().unwrap().raw_os_error(),
        Some(libc::EBADF)
    );
    drop(fs);
    let _ = std::fs::remove_dir_all(vol);
    let _ = std::fs::remove_dir_all(share);
}

#[test]
fn metadata_open_rejects_symlink() {
    let (vol, ov) = fixture();
    drop(ov);
    let meta = vol.join("rootfs-upper/.sandswap-meta");
    std::fs::remove_file(&meta).unwrap();
    let target = vol.join("outside-meta");
    std::fs::write(&target, b"x").unwrap();
    symlink(&target, &meta).unwrap();
    assert!(Overlay::from_volume_dir(&vol).is_err());
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn volume_root_raw_open_and_readdir_are_refused() {
    let (vol, _ov) = fixture();
    let share = tmpdir();
    let cfg = crate::passthrough::Config {
        root_dir: share.to_string_lossy().to_string(),
        ..Default::default()
    };
    let inner = PassthroughFs::new(cfg).unwrap();
    let fs = SandswapFs::new(inner);
    fs.install_overlay(prepared_for_test(&vol), &vol).unwrap();
    fs.state.lock().unwrap().volume_root = Some(12345);
    fs.volume_root_ino.store(12345, Ordering::Release);
    let ctx = Context { uid: 0, gid: 0, pid: 0 };
    assert_eq!(
        fs.open(ctx, 12345, false, libc::O_RDONLY as u32)
            .err()
            .unwrap()
            .raw_os_error(),
        Some(libc::EISDIR)
    );
    assert_eq!(
        fs.readdir(ctx, 12345, 0, 4096, 0)
            .err()
            .unwrap()
            .raw_os_error(),
        Some(libc::EBADF)
    );
    for hidden in [
        b".home.orphan-1\0".as_slice(),
        b".rootfs-upper.pre-swap-1\0",
        b"..rootfs-upper.pre-swap-1.orphan-1\0",
        b"home.pre-attach-1\0",
    ] {
        let n = Name::parse(hidden).unwrap();
        assert!(
            fs.lookup(ctx, 12345, &n, None).is_err(),
            "orphan/control name {:?} must be hidden",
            hidden
        );
        assert!(fs.volume_control_denied(12345, &n));
    }
    drop(fs);
    let _ = std::fs::remove_dir_all(vol);
    let _ = std::fs::remove_dir_all(share);
}

#[test]
fn ubuntu_rootfs_symlink_chain_and_loader_read() {
    // Diagnostic against the repo's real Ubuntu rootfs: the dynamic
    // loader path is a chain of relative symlinks and the shell is a
    // dynamically linked ELF. Skips when the artifact is absent.
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let src = repo.join("output/rootfs-ubuntu");
    if !src.is_dir() {
        return;
    }
    let vol = repo.join(format!("output/.overlay-ubuntu-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&vol);
    std::fs::create_dir_all(&vol).unwrap();
    let lower = vol.join("rootfs");
    let cp = std::process::Command::new("cp")
        .args(["-al", src.to_str().unwrap(), lower.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(cp.success(), "cp -al failed");
    let upper = vol.join("rootfs-upper");
    std::fs::create_dir_all(&upper).unwrap();
    std::fs::write(vol.join(".template"), b"ubuntu:v1\n").unwrap();
    std::fs::write(upper.join(".sandswap-template"), b"ubuntu:v1\n").unwrap();
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();

    let bin = root_lookup(&mut ov, b"bin").unwrap();
    assert_eq!(ov.readlink(bin.inode).unwrap(), b"usr/bin");
    let usr = root_lookup(&mut ov, b"usr").unwrap();
    let usr_bin = lookup(&mut ov, usr.inode, b"bin").unwrap();
    let sh = lookup(&mut ov, usr_bin.inode, b"sh").unwrap();
    assert_eq!(ov.readlink(sh.inode).unwrap(), b"dash");
    let dash = lookup(&mut ov, usr_bin.inode, b"dash").unwrap();
    assert_eq!(dash.attr.st_mode & libc::S_IFMT, libc::S_IFREG);
    let (h, _) = ov.open_file(dash.inode, libc::O_RDONLY as u32).unwrap();
    let data = read_file(file_of(&ov, h.unwrap()));
    assert!(data.len() as i64 >= dash.attr.st_size);
    assert_eq!(&data[..4], b"\x7fELF", "dash is not an ELF through the overlay");

    let lib64 = root_lookup(&mut ov, b"lib64").unwrap();
    assert_eq!(ov.readlink(lib64.inode).unwrap(), b"usr/lib64");
    let usr_lib64 = lookup(&mut ov, usr.inode, b"lib64").unwrap();
    let ld = lookup(&mut ov, usr_lib64.inode, b"ld-linux-x86-64.so.2").unwrap();
    assert_eq!(
        ov.readlink(ld.inode).unwrap(),
        b"../lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"
    );
    let lib = lookup(&mut ov, usr.inode, b"lib").unwrap();
    let arch = lookup(&mut ov, lib.inode, b"x86_64-linux-gnu").unwrap();
    let ld_real = lookup(&mut ov, arch.inode, b"ld-linux-x86-64.so.2").unwrap();
    let (h, _) = ov.open_file(ld_real.inode, libc::O_RDONLY as u32).unwrap();
    let data = read_file(file_of(&ov, h.unwrap()));
    assert_eq!(&data[..4], b"\x7fELF", "loader is not an ELF through the overlay");

    drop(ov);
    let _ = std::fs::remove_dir_all(&vol);
}

#[test]
fn setattr_records_virtual_metadata() {
    let (vol, mut ov) = fixture();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let hosts = lookup(&mut ov, etc.inode, b"hosts").unwrap();
    let mut attr = hosts.attr;
    attr.st_uid = 1000;
    attr.st_gid = 1000;
    attr.st_mode = (attr.st_mode & libc::S_IFMT) | 0o400;
    let (new, _) = ov
        .setattr(
            hosts.inode,
            attr,
            None,
            SetattrValid::UID | SetattrValid::GID | SetattrValid::MODE,
        )
        .unwrap();
    assert_eq!(new.st_uid, 1000);
    assert_eq!(new.st_gid, 1000);
    assert_eq!(new.st_mode & 0o7777, 0o400);
    // Host ownership/mode is untouched: the daemon still owns a 0644
    // lower file, and no host SUID bit is ever set.
    let host = std::fs::metadata(vol.join("rootfs/etc/hosts")).unwrap();
    assert_eq!(host.mode() & 0o7777, 0o644);
}

#[test]
fn exec_open_flags_are_stripped_before_openat2() {
    // execve() opens the binary with the kernel-internal `__FMODE_EXEC`
    // bit (FMODE_EXEC, 1 << 5) in the FUSE open flags. The legacy
    // openat(2) path the inner passthrough uses ignores bits outside
    // VALID_OPEN_FLAGS, but the overlay's openat2(2) resolution rejects
    // them with EINVAL; open_in_root must strip the bit or every exec of
    // an overlay-served file fails with EINVAL.
    let (vol, mut ov) = fixture();
    let usr = root_lookup(&mut ov, b"usr").unwrap();
    let bin = lookup(&mut ov, usr.inode, b"bin").unwrap();
    let tool = lookup(&mut ov, bin.inode, b"tool").unwrap();
    let flags = libc::O_RDONLY as u32 | FMODE_EXEC_FLAG as u32;
    let (h, _) = ov
        .open_file(tool.inode, flags)
        .expect("exec-style open must succeed");
    assert_eq!(read_file(file_of(&ov, h.unwrap())), b"tool\n");
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn create_records_the_creating_uid_as_virtual_owner() {
    // A non-root creator (apt's `_apt`, 42:65534) must remain the owner of
    // its new file/dir, otherwise the kernel rejects its later
    // fchmod/fchown with EPERM before the request reaches the overlay.
    let (vol, mut ov) = fixture();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let (entry, _h, _) = ov
        .create(
            etc.inode,
            b"apt-file",
            0o644,
            libc::O_WRONLY as u32,
            0o022,
            42,
            65534,
        )
        .unwrap();
    assert_eq!(entry.attr.st_uid, 42);
    assert_eq!(entry.attr.st_gid, 65534);
    let again = lookup(&mut ov, etc.inode, b"apt-file").unwrap();
    assert_eq!(again.attr.st_uid, 42);
    assert_eq!(again.attr.st_gid, 65534);

    let dir = ov.mkdir(etc.inode, b"apt-dir", 0o700, 0, 42, 65534).unwrap();
    assert_eq!(dir.attr.st_uid, 42);
    assert_eq!(dir.attr.st_gid, 65534);
    let target = CString::new("target").unwrap();
    let link = ov
        .symlink(etc.inode, b"apt-link", target.as_c_str(), 42, 65534)
        .unwrap();
    assert_eq!(link.attr.st_uid, 42);
    assert_eq!(link.attr.st_gid, 65534);
    let node = ov
        .mknod(
            etc.inode,
            b"apt-fifo",
            libc::S_IFIFO | 0o600,
            0,
            0,
            42,
            65534,
        )
        .unwrap();
    assert_eq!(node.attr.st_uid, 42);
    assert_eq!(node.attr.st_gid, 65534);

    // Root-created objects keep the default 0:0 presentation.
    let (root_file, _h2, _) = ov
        .create(
            etc.inode,
            b"root-file",
            0o644,
            libc::O_WRONLY as u32,
            0o022,
            0,
            0,
        )
        .unwrap();
    assert_eq!(root_file.attr.st_uid, 0);
    assert_eq!(root_file.attr.st_gid, 0);
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn upper_objects_carry_the_shared_group_access() {
    // The provision identity (not the upper's owner) must be able to
    // reclaim the upper on workspace-only swap/delete: host files get
    // group rw, host dirs group rwx + setgid, matching the template and
    // volume storage contract. The guest mode stays the requested one.
    let (vol, mut ov) = fixture();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    ov.create(
        etc.inode,
        b"shared",
        0o640,
        libc::O_WRONLY as u32,
        0,
        42,
        65534,
    )
    .unwrap();
    let host = std::fs::metadata(vol.join("rootfs-upper/etc/shared")).unwrap();
    assert_eq!(host.mode() & 0o7777, 0o660);
    let ent = lookup(&mut ov, etc.inode, b"shared").unwrap();
    assert_eq!(ent.attr.st_mode & 0o7777, 0o640);

    ov.create(
        etc.inode,
        b"nested-file",
        0o644,
        libc::O_WRONLY as u32,
        0,
        0,
        0,
    )
    .unwrap();
    let host_dir = std::fs::metadata(vol.join("rootfs-upper/etc")).unwrap();
    assert_eq!(host_dir.mode() & 0o7777, 0o2775);
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn virtual_xattrs_roundtrip_and_mask_lower() {
    let (vol, mut ov) = fixture();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let hosts = lookup(&mut ov, etc.inode, b"hosts").unwrap();

    ov.xattr_set(hosts.inode, b"user.test", b"hello", 0).unwrap();
    match ov.xattr_get(hosts.inode, b"user.test", 0).unwrap() {
        GetxattrReply::Count(n) => assert_eq!(n, 5),
        other => panic!("expected count, got {other:?}"),
    }
    match ov.xattr_get(hosts.inode, b"user.test", 5).unwrap() {
        GetxattrReply::Value(v) => assert_eq!(v, b"hello"),
        other => panic!("expected value, got {other:?}"),
    }
    assert_eq!(
        ov.xattr_set(hosts.inode, b"user.test", b"x", 1)
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EEXIST)
    );
    assert_eq!(
        ov.xattr_set(hosts.inode, b"user.missing", b"x", 2)
            .unwrap_err()
            .raw_os_error(),
        Some(libc::ENODATA)
    );
    let list = match ov.xattr_list(hosts.inode, 0).unwrap() {
        ListxattrReply::Count(n) => n,
        other => panic!("expected count, got {other:?}"),
    };
    assert!(list >= 6);

    // A host xattr on the lower file is visible read-through, can be
    // masked by removexattr, and is restored by a virtual set.
    let path = CString::new(vol.join("rootfs/etc/hosts").to_str().unwrap()).unwrap();
    let name = CString::new("user.lower").unwrap();
    let val = b"lv";
    let rc = unsafe {
        libc::setxattr(
            path.as_ptr(),
            name.as_ptr(),
            val.as_ptr() as *const libc::c_void,
            val.len(),
            0,
        )
    };
    if rc == 0 {
        match ov.xattr_get(hosts.inode, b"user.lower", 0).unwrap() {
            GetxattrReply::Count(n) => assert_eq!(n, 2),
            other => panic!("expected lower count, got {other:?}"),
        }
        ov.xattr_remove(hosts.inode, b"user.lower").unwrap();
        assert_eq!(
            ov.xattr_get(hosts.inode, b"user.lower", 0)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENODATA)
        );
        ov.xattr_set(hosts.inode, b"user.lower", b"v2", 0).unwrap();
        match ov.xattr_get(hosts.inode, b"user.lower", 2).unwrap() {
            GetxattrReply::Value(v) => assert_eq!(v, b"v2"),
            other => panic!("expected virtual value, got {other:?}"),
        }
    }
    ov.xattr_remove(hosts.inode, b"user.test").unwrap();
    assert_eq!(
        ov.xattr_get(hosts.inode, b"user.test", 0)
            .unwrap_err()
            .raw_os_error(),
        Some(libc::ENODATA)
    );
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn xattr_caps_are_enforced() {
    let (vol, mut ov) = fixture();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let hosts = lookup(&mut ov, etc.inode, b"hosts").unwrap();
    let big = vec![7u8; MAX_XATTR_VALUE + 1];
    assert_eq!(
        ov.xattr_set(hosts.inode, b"user.big", &big, 0)
            .unwrap_err()
            .raw_os_error(),
        Some(libc::E2BIG)
    );
    let long_name = vec![b'a'; MAX_XATTR_NAME + 1];
    assert_eq!(
        ov.xattr_set(hosts.inode, &long_name, b"v", 0)
            .unwrap_err()
            .raw_os_error(),
        Some(libc::E2BIG)
    );
    assert_eq!(
        ov.record_xattr_removed(b"etc/hosts", &long_name)
            .unwrap_err()
            .raw_os_error(),
        Some(libc::E2BIG)
    );
    let full_value = vec![1u8; MAX_XATTR_VALUE];
    let mut hit_aggregate_cap = false;
    for i in 0..80u32 {
        let name = format!("user.agg{i}");
        match ov.xattr_set(hosts.inode, name.as_bytes(), &full_value, 0) {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(libc::ENOSPC) => {
                hit_aggregate_cap = true;
                break;
            }
            Err(e) => panic!("unexpected xattr error: {:?}", e),
        }
    }
    assert!(
        hit_aggregate_cap,
        "aggregate xattr cap must reject overflow with ENOSPC"
    );
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn metadata_roundtrip_and_tombstone() {
    let (vol, mut ov) = fixture();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    ov.record_override(b"etc/hosts", |o| {
        o.uid = Some(7);
        o.mode = Some(0o640);
    })
    .unwrap();
    ov.record_xattr_set(b"etc/hosts", b"user.k", b"v").unwrap();
    ov.sync_meta().unwrap();
    drop(ov);

    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let hosts2 = lookup(&mut ov, etc.inode, b"hosts").unwrap();
    assert_eq!(hosts2.attr.st_uid, 7);
    assert_eq!(hosts2.attr.st_mode & 0o7777, 0o640);
    match ov.xattr_get(hosts2.inode, b"user.k", 1).unwrap() {
        GetxattrReply::Value(v) => assert_eq!(v, b"v"),
        other => panic!("expected value, got {other:?}"),
    }
    // Unlink tombstones the path; recreate starts clean.
    ov.unlink(etc.inode, b"hosts").unwrap();
    ov.sync_meta().unwrap();
    drop(ov);
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let (entry, _h, _) = ov
        .create(
            etc.inode,
            b"hosts",
            0o644,
            libc::O_WRONLY as u32,
            0o022,
            0,
            0,
        )
        .unwrap();
    assert_eq!(entry.attr.st_uid, 0);
    assert_eq!(entry.attr.st_mode & 0o7777, 0o644);
    assert_eq!(
        ov.xattr_get(entry.inode, b"user.k", 0)
            .unwrap_err()
            .raw_os_error(),
        Some(libc::ENODATA)
    );
    ov.sync_meta().unwrap();
    drop(ov);

    // The recreate-after-tombstone record survives a reload without
    // resurrecting the deleted path's old fields/xattrs.
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let hosts3 = lookup(&mut ov, etc.inode, b"hosts").unwrap();
    assert_eq!(hosts3.attr.st_uid, 0);
    assert_eq!(hosts3.attr.st_mode & 0o7777, 0o644);
    assert_eq!(
        ov.xattr_get(hosts3.inode, b"user.k", 0)
            .unwrap_err()
            .raw_os_error(),
        Some(libc::ENODATA)
    );

    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn wal_delete_removes_prior_entries_but_keeps_later_ones() {
    let (vol, mut ov) = fixture();
    ov.record_override(b"etc/dir/old", |o| o.mode = Some(0o600))
        .unwrap();
    ov.with_meta(&wal_delete(b"etc/dir"), |_| Ok(())).unwrap();
    ov.record_override(b"etc/dir/new", |o| o.mode = Some(0o640))
        .unwrap();
    drop(ov);
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    assert!(!ov
        .overrides
        .get(b"etc/dir/old".as_slice())
        .unwrap()
        .is_some());
    assert_eq!(
        ov.overrides
            .get(b"etc/dir/new".as_slice())
            .unwrap()
            .unwrap()
            .mode,
        Some(0o640)
    );
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn copy_up_preserves_existing_mode_override() {
    let (vol, mut ov) = fixture();
    let usr = root_lookup(&mut ov, b"usr").unwrap();
    let bin = lookup(&mut ov, usr.inode, b"bin").unwrap();
    let tool = lookup(&mut ov, bin.inode, b"tool").unwrap();
    ov.record_override(b"usr/bin/tool", |o| o.mode = Some(0o600))
        .unwrap();
    let (h, _) = ov
        .open_file(tool.inode, libc::O_RDWR as u32)
        .unwrap();
    let (st, _) = ov.getattr(tool.inode, h).unwrap();
    assert_eq!(st.st_mode & 0o7777, 0o600);
    drop(ov);
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(
        ov.overrides
            .get(b"usr/bin/tool".as_slice())
            .unwrap()
            .and_then(|o| o.mode),
        Some(0o600)
    );
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn rename_override_survives_compaction_triggered_mid_move() {
    let (vol, mut ov) = fixture();
    let usr = root_lookup(&mut ov, b"usr").unwrap();
    let bin = lookup(&mut ov, usr.inode, b"bin").unwrap();
    ov.create(
        bin.inode,
        b"moveme",
        0o644,
        libc::O_WRONLY as u32,
        0,
        42,
        42,
    )
    .unwrap();
    ov.record_override(b"usr/bin/moveme", |o| o.mode = Some(0o600))
        .unwrap();
    // Force the next metadata append to trigger the synchronous
    // compaction path while move_inode_path is publishing the move.
    ov.meta_appended = MAX_WAL_BYTES - 1;
    ov.rename(bin.inode, b"moveme", bin.inode, b"moved", 0)
        .unwrap();
    drop(ov);
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    assert!(!ov
        .overrides
        .get(b"usr/bin/moveme".as_slice())
        .unwrap()
        .is_some());
    assert_eq!(
        ov.overrides
            .get(b"usr/bin/moved".as_slice())
            .unwrap()
            .and_then(|o| o.mode),
        Some(0o600)
    );
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn metadata_compaction_bounds_the_log() {
    let (vol, mut ov) = fixture();
    for i in 0..500 {
        let p = format!("etc/file-{i}");
        ov.record_override(p.as_bytes(), |o| o.mode = Some(0o600))
            .unwrap();
    }
    ov.compact_meta().unwrap();
    let data = std::fs::read(vol.join("rootfs-upper/.sandswap-meta")).unwrap();
    assert!(data.starts_with(&metadata::INDEX_MAGIC[..]));
    assert!(
        data.len() < 200 * 1024,
        "compacted log is {} bytes",
        data.len()
    );
    drop(ov);
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(ov.overrides.usage.paths, 500);
    assert_eq!(
        ov.overrides
            .get(b"etc/file-499".as_slice())
            .unwrap()
            .unwrap()
            .mode,
        Some(0o600)
    );
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn metadata_parser_survives_hostile_and_truncated_input() {
    let (vol, _ov) = fixture();
    let meta = vol.join("rootfs-upper/.sandswap-meta");
    let mut body = metadata::indexed_header(0, 0, &[]).to_vec();
    for i in 0..2000u32 {
        let path = format!("p{i}");
        let ov = Override {
            mode: Some(0o600),
            ..Default::default()
        };
        body.extend_from_slice(&encode_meta_frame(&wal_meta(
            path.as_bytes(),
            &ov,
        )));
    }
    std::fs::write(&meta, &body).unwrap();
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(ov.overrides.usage.paths, 2000);

    // Truncating the final frame leaves a torn append: the valid prefix
    // loads and a reload sees the partial frame ignored.
    let bytes = std::fs::read(&meta).unwrap();
    std::fs::write(&meta, &bytes[..bytes.len() - 3]).unwrap();
    let ov2 = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(ov2.overrides.usage.paths, 1999);
    assert!(ov2.meta_truncate_to.is_some());

    // Malformed complete frames fail closed rather than being skipped.
    for payload in [
        vec![0xffu8],
        {
            let mut p = vec![WAL_SET_META];
            put_bytes(&mut p, b"../escape");
            p.push(0);
            p
        },
        {
            let mut p = vec![WAL_SET_XATTR];
            put_bytes(&mut p, b"etc/hosts");
            put_bytes(&mut p, b"bad");
            put_bytes(&mut p, b"value");
            p.push(9);
            p
        },
    ] {
        let mut bad = metadata::indexed_header(0, 0, &[]).to_vec();
        bad.extend_from_slice(&encode_meta_frame(&payload));
        std::fs::write(&meta, &bad).unwrap();
        let err = match Overlay::from_volume_dir(&vol) {
            Ok(_) => panic!("malformed metadata payload must fail activation"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    // Oversized headers/counts and files are refused by the bounded read.
    let huge_header = metadata::indexed_header(MAX_SNAPSHOT_BYTES + 1, 0, &[]);
    std::fs::write(&meta, &huge_header).unwrap();
    assert_eq!(
        Overlay::from_volume_dir(&vol)
            .err()
            .expect("oversized snapshot must fail activation")
            .kind(),
        std::io::ErrorKind::InvalidData
    );
    let too_many = metadata::indexed_header(0, MAX_META_ENTRIES as u32 + 1, &[]);
    std::fs::write(&meta, &too_many).unwrap();
    assert_eq!(
        Overlay::from_volume_dir(&vol)
            .err()
            .expect("oversized entry count must fail activation")
            .kind(),
        std::io::ErrorKind::InvalidData
    );
    let f = std::fs::File::create(&meta).unwrap();
    f.set_len(MAX_META_FILE_BYTES + 1).unwrap();
    drop(f);
    assert_eq!(
        Overlay::from_volume_dir(&vol)
            .err()
            .expect("oversized metadata file must fail activation")
            .kind(),
        std::io::ErrorKind::InvalidData
    );

    // Deterministic byte fuzz: no panic, bounded result.
    let mut state: u64 = 0x1234_5678_9abc_def0;
    for round in 0..64 {
        let mut buf = metadata::indexed_header(0, 0, &[]).to_vec();
        let mut payload = Vec::new();
        for _ in 0..(round * 17 + 1) {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            payload.push((state >> 33) as u8);
        }
        if round % 2 == 0 {
            buf.extend_from_slice(&encode_meta_frame(&payload));
        } else {
            buf.extend_from_slice(&payload);
        }
        std::fs::write(&meta, &buf).unwrap();
        if let Ok(ov) = Overlay::from_volume_dir(&vol) {
            assert!(ov.overrides.usage.paths <= MAX_META_ENTRIES);
        }
    }
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn metadata_crc_fails_closed_and_ignores_torn_tail() {
    let (vol, mut ov) = fixture();
    ov.record_override(b"etc/hosts", |o| o.uid = Some(7))
        .unwrap();
    ov.record_override(b"etc/hosts2", |o| o.mode = Some(0o600))
        .unwrap();
    ov.compact_meta().unwrap();
    let meta = vol.join("rootfs-upper/.sandswap-meta");
    let data = std::fs::read(&meta).unwrap();
    assert!(data.starts_with(&metadata::INDEX_MAGIC[..]));

    // A corrupted snapshot byte fails the snapshot CRC check.
    let mut bad = data.clone();
    bad[META_HEADER_LEN] ^= 0xff;
    std::fs::write(&meta, &bad).unwrap();
    let err = match Overlay::from_volume_dir(&vol) {
        Ok(_) => panic!("a bad snapshot CRC must fail activation"),
        Err(e) => e,
    };
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

    // A committed WAL record whose CRC does not match must fail
    // activation rather than silently rolling metadata back.
    std::fs::write(&meta, &data).unwrap();
    drop(ov);
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    ov.record_override(b"etc/hosts3", |o| o.mode = Some(0o600))
        .unwrap();
    drop(ov);
    let wal_data = std::fs::read(&meta).unwrap();
    let snapshot_len = u64::from_le_bytes([
        wal_data[8], wal_data[9], wal_data[10], wal_data[11], wal_data[12], wal_data[13],
        wal_data[14], wal_data[15],
    ]) as usize;
    let mut bad_wal = wal_data.clone();
    bad_wal[META_HEADER_LEN + snapshot_len + 8] ^= 0xff;
    std::fs::write(&meta, &bad_wal).unwrap();
    let err = match Overlay::from_volume_dir(&vol) {
        Ok(_) => panic!("a bad WAL CRC must fail activation"),
        Err(e) => e,
    };
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

    // A torn final WAL frame is ignored; cold activation does not repair
    // the file, the next append does.
    let mut truncated = wal_data.clone();
    truncated.pop();
    std::fs::write(&meta, &truncated).unwrap();
    let ov2 = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(ov2.overrides.usage.paths, 2);
    assert!(ov2.meta_truncate_to.is_some());
    assert!(!ov2
        .overrides
        .get(b"etc/hosts3".as_slice())
        .unwrap()
        .is_some());

    // No version-migration path is kept pre-production: an unknown
    // header is refused rather than guessed.
    std::fs::write(&meta, "#sandswap-meta v999\nM\t00\t1\n").unwrap();
    assert!(Overlay::from_volume_dir(&vol).is_err());
}

#[test]
fn recreate_allocates_a_fresh_nodeid_and_keeps_the_open_snapshot() {
    let (vol, mut ov) = fixture();
    let usr = root_lookup(&mut ov, b"usr").unwrap();
    let bin = lookup(&mut ov, usr.inode, b"bin").unwrap();
    let tool = lookup(&mut ov, bin.inode, b"tool").unwrap();
    let old_id = tool.inode;
    let (h, _) = ov.open_file(old_id, libc::O_RDONLY as u32).unwrap();
    let h = h.unwrap();
    ov.record_override(b"usr/bin/tool", |o| o.mode = Some(0o600))
        .unwrap();

    ov.unlink(bin.inode, b"tool").unwrap();
    let (new_entry, _h2, _) = ov
        .create(bin.inode, b"tool", 0o644, libc::O_WRONLY as u32, 0, 0, 0)
        .unwrap();
    assert_ne!(
        new_entry.inode, old_id,
        "recreated path must get a fresh nodeid"
    );
    // The old fd still serves the old bytes and the frozen mode/st_ino.
    assert_eq!(read_file(file_of(&ov, h)), b"tool\n");
    let (st, _) = ov.getattr(old_id, Some(h)).unwrap();
    assert_eq!(st.st_mode & 0o7777, 0o600);
    assert_ne!(st.st_ino, ino_for_path(b"usr/bin/tool"));
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn chmod_at_refuses_symlinks() {
    let (vol, ov) = fixture();
    let upper = vol.join("rootfs-upper");
    let outside = vol.join("outside");
    std::fs::write(&outside, b"x").unwrap();
    symlink(&outside, upper.join("link")).unwrap();
    assert_eq!(
        super::chmod_at(&ov.upper, b"link", 0o777)
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EOPNOTSUPP)
    );
    std::fs::write(upper.join("reg"), b"x").unwrap();
    super::chmod_at(&ov.upper, b"reg", 0o600).unwrap();
    let st = std::fs::metadata(upper.join("reg")).unwrap();
    assert_eq!(st.mode() & 0o7777, 0o600);
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn metadata_stress_compacts_and_reloads() {
    let (vol, mut ov) = fixture();
    for i in 0..10_000 {
        let p = format!("etc/s{i}");
        ov.record_override(p.as_bytes(), |o| {
            o.uid = Some(42);
            o.mode = Some(0o600);
        })
        .unwrap();
        if i % 1000 == 0 {
            ov.record_xattr_set(p.as_bytes(), b"user.x", b"v").unwrap();
        }
    }
    // Churn one path past the runtime compaction threshold; the log must
    // stay bounded even though every chmod appends a record.
    for _ in 0..80_000 {
        ov.record_override(b"etc/churn", |o| o.mode = Some(0o644))
            .unwrap();
    }
    let len = std::fs::metadata(vol.join("rootfs-upper/.sandswap-meta"))
        .unwrap()
        .len();
    assert!(
        len <= MAX_META_FILE_BYTES,
        "metadata file grew to {len} bytes despite compaction"
    );
    assert!(ov.meta_appended < MAX_WAL_BYTES);
    ov.compact_meta().unwrap();
    drop(ov);
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(ov.overrides.usage.paths, 10_001);
    let o = ov.overrides.get(b"etc/s9999".as_slice()).unwrap().unwrap();
    assert_eq!(o.uid, Some(42));
    assert_eq!(o.mode, Some(0o600));
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn wire_name_and_meta_fuzz_never_panics() {
    // The wire's only name door and the untrusted metadata log are fed
    // deterministic pseudo-random bytes: neither may panic, and the
    // loader must stay within its caps.
    let mut state: u64 = 0x0ddc_0ffe_e15e_beef;
    for len in 0..512usize {
        let mut buf = vec![0u8; len];
        for b in buf.iter_mut() {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (state >> 33) as u8;
        }
        let _ = crate::filesystem::Name::parse(&buf);
    }
    let (vol, _ov) = fixture();
    let meta = vol.join("rootfs-upper/.sandswap-meta");
    for round in 0..256u32 {
        let mut buf = metadata::indexed_header(0, 0, &[]).to_vec();
        for _ in 0..(round as usize * 31 + 1) {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            buf.push((state >> 33) as u8);
        }
        std::fs::write(&meta, &buf).unwrap();
        if let Ok(ov) = Overlay::from_volume_dir(&vol) {
            assert!(ov.overrides.usage.paths <= MAX_META_ENTRIES);
        }
    }
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn large_metadata_activation_does_not_rewrite_or_compact() {
    let (vol, mut ov) = fixture();
    // Build a binary snapshot larger than the old 4 MiB compaction
    // threshold without paying for 45k WAL appends.
    for i in 0..45_000u32 {
        let mut rel = format!("etc/large-dir-{i:08}/").into_bytes();
        rel.extend(std::iter::repeat(b'x').take(70));
        ov.record_override(&rel, |o| o.mode = Some(0o600)).unwrap();
    }
    ov.compact_meta().unwrap();
    let meta = vol.join("rootfs-upper/.sandswap-meta");
    let before = std::fs::metadata(&meta).unwrap();
    assert!(
        before.len() > 4 * 1024 * 1024,
        "snapshot is only {} bytes",
        before.len()
    );
    assert!(before.len() <= META_HEADER_LEN as u64 + MAX_SNAPSHOT_BYTES);
    let before_ino = before.ino();
    let before_mtime = before.mtime();
    let before_len = before.len();
    drop(ov);

    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(ov.overrides.usage.paths, 45_000);
    assert_eq!(ov.overrides.resident_pages(), 0);
    assert_eq!(ov.meta_appended, 0);
    let after = std::fs::metadata(&meta).unwrap();
    assert_eq!(after.ino(), before_ino, "activation rewrote metadata");
    assert_eq!(after.mtime(), before_mtime);
    assert_eq!(after.len(), before_len);

    // One appended record only extends the WAL; a >4 MiB snapshot must
    // not trigger compaction on append.
    ov.record_override(b"etc/small", |o| o.mode = Some(0o600))
        .unwrap();
    let after_append = std::fs::metadata(&meta).unwrap();
    assert_eq!(after_append.ino(), before_ino);
    assert!(after_append.len() > before_len);
    assert!(after_append.len() - before_len < 256);
    assert_eq!(ov.meta_appended, after_append.len() - before_len);
    drop(ov);

    let ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(ov.overrides.usage.paths, 45_001);
    assert_eq!(ov.overrides.resident_pages(), 1);
    assert!(ov.overrides.get(b"etc/small".as_slice()).unwrap().is_some());
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn empty_metadata_activation_is_lazy_and_torn_tail_repairs_on_append() {
    let (vol, ov) = fixture();
    let meta = vol.join("rootfs-upper/.sandswap-meta");
    assert_eq!(std::fs::metadata(&meta).unwrap().len(), 0);
    drop(ov);
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(std::fs::metadata(&meta).unwrap().len(), 0);
    ov.record_override(b"etc/hosts", |o| o.mode = Some(0o600))
        .unwrap();
    ov.compact_meta().unwrap();
    drop(ov);

    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    ov.record_override(b"etc/torn", |o| o.mode = Some(0o600))
        .unwrap();
    drop(ov);
    let bytes = std::fs::read(&meta).unwrap();
    std::fs::write(&meta, &bytes[..bytes.len() - 1]).unwrap();
    let torn_len = std::fs::metadata(&meta).unwrap().len();
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    assert!(ov.meta_truncate_to.is_some());
    assert_eq!(ov.meta_appended, 0);
    assert_eq!(
        std::fs::metadata(&meta).unwrap().len(),
        torn_len,
        "cold activation must not repair metadata on disk"
    );

    ov.record_override(b"etc/after", |o| o.mode = Some(0o600))
        .unwrap();
    let repaired = std::fs::metadata(&meta).unwrap().len();
    assert!(repaired < torn_len + 64);
    drop(ov);
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(ov.overrides.usage.paths, 2);
    assert!(ov.overrides.get(b"etc/hosts".as_slice()).unwrap().is_some());
    assert!(ov.overrides.get(b"etc/after".as_slice()).unwrap().is_some());
    assert!(!ov.overrides.get(b"etc/torn".as_slice()).unwrap().is_some());
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn fsyncdir_persists_upper_dir_and_meta() {
    let (vol, mut ov) = fixture();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    // Copy etc up by creating a child, then fsync the directory.
    ov.create(
        etc.inode,
        b"f",
        0o644,
        libc::O_WRONLY as u32,
        0,
        0,
        0,
    )
    .unwrap();
    ov.fsyncdir(etc.inode, false).unwrap();
    let root = ov.root_id;
    ov.fsyncdir(root, true).unwrap();
    let hosts = lookup(&mut ov, etc.inode, b"hosts").unwrap();
    assert_eq!(
        ov.fsyncdir(hosts.inode, false).unwrap_err().raw_os_error(),
        Some(libc::ENOTDIR)
    );
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn copy_fd_fallback_copies_bytes() {
    let dir = tmpdir();
    let src_path = dir.join("src");
    let dst_path = dir.join("dst");
    let payload: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(&src_path, &payload).unwrap();
    let src = std::fs::File::open(&src_path).unwrap();
    let dst_file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&dst_path)
        .unwrap();
    super::copy_fd_fallback(&src, &dst_file, 70001).unwrap();
    assert_eq!(std::fs::read(&dst_path).unwrap(), &payload[..70001]);
    super::copy_fd_fallback(&src, &dst_file, u64::MAX).unwrap();
    assert_eq!(std::fs::read(&dst_path).unwrap(), payload);
    // Calling again at EOF is a harmless no-op.
    super::copy_fd_fallback(&src, &dst_file, u64::MAX).unwrap();
    assert_eq!(std::fs::read(&dst_path).unwrap(), payload);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn lower_mount_verification_rejects_plain_directory() {
    let (vol, _ov) = fixture();
    let err = match Overlay::from_volume_dir_verified(&vol) {
        Ok(_) => panic!("plain lower must be refused"),
        Err(e) => e,
    };
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn prepare_overlay_installs_under_lock_and_rechecks_the_stamp() {
    let (vol, _ov) = fixture();
    let share = tmpdir();
    let cfg = crate::passthrough::Config {
        root_dir: share.to_string_lossy().to_string(),
        ..Default::default()
    };
    let fs = SandswapFs::new(PassthroughFs::new(cfg).unwrap());

    // Prepare outside any lock; install consumes the prepared handle.
    let prepared = prepared_for_test(&vol);
    fs.install_overlay(prepared, &vol).unwrap();
    assert!(fs
        .overlay_active
        .load(std::sync::atomic::Ordering::Acquire));

    // A re-stamp between preparation and installation must refuse to
    // install the stale backend.
    let prepared = prepared_for_test(&vol);
    std::fs::write(vol.join(".template"), b"app:v2\n").unwrap();
    let err = fs.install_overlay(prepared, &vol).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert!(fs
        .overlay_active
        .load(std::sync::atomic::Ordering::Acquire),
        "refused install must leave the previous backend active");

    // Two prepared handles are independent: dropping one cannot affect the
    // other (no shared prepared slot).
    std::fs::write(vol.join(".template"), b"app:v1\n").unwrap();
    let first = prepared_for_test(&vol);
    let second = prepared_for_test(&vol);
    drop(first);
    fs.install_overlay(second, &vol).unwrap();
    assert!(fs
        .overlay_active
        .load(std::sync::atomic::Ordering::Acquire));

    let _ = std::fs::remove_dir_all(vol);
    let _ = std::fs::remove_dir_all(share);
}

#[test]
fn full_path_table_rejects_new_names_but_permits_updates_and_reuse() {
    let (vol, mut ov) = fixture();
    let root = ov.root_id;
    let (file, _, _) = ov
        .create(root, b"keep", 0o600, libc::O_WRONLY as u32, 0, 42, 7)
        .unwrap();
    let before = ov.overrides.usage;
    // Account for the untouched pages without allocating half a million entries.
    ov.overrides.usage.paths = MAX_META_ENTRIES;
    let len = ov.meta.metadata().unwrap().len();
    let target = CString::new("keep").unwrap();
    for err in [
        ov.create(root, b"denied", 0o600, libc::O_WRONLY as u32, 0, 0, 0)
            .err(),
        ov.mkdir(root, b"denied", 0o700, 0, 0, 0).err(),
        ov.symlink(root, b"denied", &target, 42, 7).err(),
        ov.link(file.inode, root, b"denied").err(),
        ov.record_override(b"etc/hosts", |o| o.uid = Some(1234))
            .err(),
        ov.record_xattr_set(b"etc/hosts", b"user.x", b"v").err(),
        ov.rename(root, b"usr", root, b"denied", 0).err(),
    ] {
        assert_eq!(err.unwrap().raw_os_error(), Some(libc::ENOSPC));
    }
    assert!(!vol.join("rootfs-upper/denied").exists());
    assert!(!ov.has_whiteout(b"", b"usr"));
    assert_eq!(ov.meta.metadata().unwrap().len(), len);
    ov.record_override(b"keep", |o| o.mode = Some(0o640))
        .unwrap();
    ov.unlink(root, b"keep").unwrap();
    ov.create(root, b"new", 0o600, libc::O_WRONLY as u32, 0, 1234, 1234)
        .unwrap();
    assert_eq!(ov.overrides.usage.paths, MAX_META_ENTRIES);
    ov.overrides.usage.paths = before.paths;
    ov.sync_meta().unwrap();
    drop(ov);
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    let attr = root_lookup(&mut ov, b"new").unwrap().attr;
    assert_eq!(
        (attr.st_uid, attr.st_gid, attr.st_mode & 0o7777),
        (1234, 1234, 0o600)
    );
    assert!(ov.overrides.get(b"keep").unwrap().is_none());
    std::fs::remove_dir_all(vol).unwrap();
}

#[test]
fn full_snapshot_prices_entire_rename_and_combined_setattr_before_publish() {
    let (vol, mut ov) = fixture();
    let root = ov.root_id;
    let dir = ov.mkdir(root, b"a", 0o755, 0, 0, 0).unwrap();
    let (f, h, _) = ov
        .create(dir.inode, b"file", 0o600, libc::O_RDWR as u32, 0, 0, 0)
        .unwrap();
    file_of(&ov, h.unwrap()).set_len(15).unwrap();
    ov.record_xattr_set(b"a/file", b"user.k", b"data").unwrap();
    ov.record_xattr_removed(b"a/file", b"user.hidden").unwrap();
    let actual = ov.overrides.usage;
    let len = ov.meta.metadata().unwrap().len();
    ov.overrides.usage.bytes = MAX_SNAPSHOT_BYTES as usize - 1;
    // Both the directory and its child grow by a byte.
    let e = ov.rename(root, b"a", root, b"ab", 0).unwrap_err();
    assert_eq!(e.raw_os_error(), Some(libc::ENOSPC));
    let mut attr = f.attr;
    attr.st_size = 0;
    attr.st_mode = 0o777;
    attr.st_uid = 1234;
    let e = ov
        .setattr(
            f.inode,
            attr,
            h,
            SetattrValid::MODE | SetattrValid::UID | SetattrValid::SIZE,
        )
        .unwrap_err();
    assert_eq!(e.raw_os_error(), Some(libc::ENOSPC));
    assert_eq!(file_of(&ov, h.unwrap()).metadata().unwrap().len(), 15);
    assert!(vol.join("rootfs-upper/a/file").exists());
    assert!(!vol.join("rootfs-upper/ab").exists());
    assert_eq!(ov.meta.metadata().unwrap().len(), len);
    ov.overrides.usage.bytes -= 1;
    ov.rename(root, b"a", root, b"ab", 0).unwrap();
    assert_eq!(ov.overrides.usage.bytes, MAX_SNAPSHOT_BYTES as usize);
    ov.overrides.usage.bytes = actual.bytes + 2;
    let expected = ov.overrides.usage;
    drop(ov);
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(ov.overrides.usage, expected);
    ov.compact_meta().unwrap();
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    let entry = ov.overrides.get(b"ab/file").unwrap().unwrap();
    assert_eq!(entry.mode, Some(0o600));
    assert_eq!(entry.xattrs[b"user.k".as_slice()], b"data");
    assert!(entry.xattr_removed.contains(b"user.hidden".as_slice()));
    assert_eq!(ov.overrides.usage, expected);
    std::fs::remove_dir_all(vol).unwrap();
}

#[test]
fn append_failure_is_sticky_and_previous_permissions_survive() {
    let (vol, mut ov) = fixture();
    ov.record_override(b"etc/hosts", |o| o.mode = Some(0o600))
        .unwrap();
    ov.sync_meta().unwrap();
    ov.meta = File::open(vol.join("rootfs-upper/.sandswap-meta")).unwrap();
    let e = ov
        .record_override(b"etc/hosts", |o| o.mode = Some(0o777))
        .unwrap_err();
    assert_eq!(e.raw_os_error(), Some(libc::EBADF));
    assert_eq!(
        ov.overrides.get(b"etc/hosts").unwrap().unwrap().mode,
        Some(0o600)
    );
    assert_eq!(
        ov.fsyncdir(ov.root_id, false).unwrap_err().raw_os_error(),
        Some(libc::EBADF)
    );
    assert!(ov
        .record_xattr_set(b"etc/hosts", b"user.x", b"lost")
        .is_err());
    drop(ov);
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    let o = ov.overrides.get(b"etc/hosts").unwrap().unwrap();
    assert_eq!(o.mode, Some(0o600));
    assert!(o.xattrs.is_empty());
    std::fs::remove_dir_all(vol).unwrap();
}

#[test]
fn checkpoint_failure_does_not_publish_an_unlogged_create() {
    let (vol, mut ov) = fixture();
    ov.record_override(b"etc/hosts", |o| o.uid = Some(42))
        .unwrap();
    let original = std::fs::read(vol.join("rootfs-upper/.sandswap-meta")).unwrap();
    std::fs::create_dir(vol.join("rootfs-upper/.sandswap-meta.tmp")).unwrap();
    ov.meta_appended = MAX_WAL_BYTES - 1;
    let error = ov
        .create(ov.root_id, b"denied", 0o600, libc::O_WRONLY as u32, 0, 1, 1)
        .err()
        .unwrap();
    assert_eq!(error.raw_os_error(), Some(libc::EISDIR));
    assert!(ov.sync_meta().is_err());
    assert!(!vol.join("rootfs-upper/denied").exists());
    assert_eq!(
        std::fs::read(vol.join("rootfs-upper/.sandswap-meta")).unwrap(),
        original
    );
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(
        ov.overrides.get(b"etc/hosts").unwrap().unwrap().uid,
        Some(42)
    );
    std::fs::remove_dir_all(vol).unwrap();
}

#[test]
fn failed_namespace_operation_truncates_its_frame_and_sync_errors_propagate() {
    let (vol, mut ov) = fixture();
    ov.record_override(b"etc/hosts", |o| o.mode = Some(0o600))
        .unwrap();
    let len = ov.meta.metadata().unwrap().len();
    let payload = wal_delete(b"etc/hosts");
    let e = ov
        .with_meta(&payload, |_| Err::<(), _>(einval()))
        .unwrap_err();
    assert_eq!(e.raw_os_error(), Some(libc::EINVAL));
    assert_eq!(ov.meta.metadata().unwrap().len(), len);
    ov.record_override(b"etc/hosts", |o| o.uid = Some(42))
        .unwrap();
    ov.meta = File::open("/dev/null").unwrap();
    assert_eq!(
        ov.sync_meta().unwrap_err().raw_os_error(),
        Some(libc::EINVAL)
    );
    assert_eq!(
        ov.fsyncdir(ov.root_id, true).unwrap_err().raw_os_error(),
        Some(libc::EINVAL)
    );
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    let entry = ov.overrides.get(b"etc/hosts").unwrap().unwrap();
    assert_eq!((entry.mode, entry.uid), (Some(0o600), Some(42)));
    std::fs::remove_dir_all(vol).unwrap();
}

#[test]
fn lazy_corruption_never_falls_back_to_host_permissions() {
    let (vol, mut ov) = fixture();
    for i in 0..600 {
        ov.record_override(format!("a{:03}", i).as_bytes(), |o| o.mode = Some(0o640))
            .unwrap();
    }
    ov.record_override(b"etc/hosts", |o| o.mode = Some(0o600))
        .unwrap();
    ov.compact_meta().unwrap();
    drop(ov);
    let path = vol.join("rootfs-upper/.sandswap-meta");
    let mut bytes = std::fs::read(&path).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    std::fs::write(&path, &bytes).unwrap();
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(ov.overrides.resident_pages(), 0);
    assert_eq!(
        ov.overrides.get(b"a001").unwrap().unwrap().mode,
        Some(0o640)
    );
    assert_eq!(ov.overrides.resident_pages(), 1);
    assert!(root_lookup(&mut ov, b"etc").is_err());
    assert!(ov
        .record_override(b"a001", |o| o.mode = Some(0o777))
        .is_err());
    assert!(ov.sync_meta().is_err());
    assert!(ov
        .record_override(b"etc/hosts", |o| o.mode = Some(0o777))
        .is_err());
    assert!(ov.compact_meta().is_err());
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    std::fs::remove_dir_all(vol).unwrap();
}

fn test_router(vol: &Path) -> SandswapFs {
    SandswapFs::new(
        PassthroughFs::new(crate::passthrough::Config {
            root_dir: vol.to_string_lossy().into_owned(),
            ..Default::default()
        })
        .unwrap(),
    )
}

#[test]
fn full_lower_tree_can_reclaim_paths_and_bytes_through_missing_parents() {
    for dir in [false, true] {
        let (vol, mut ov) = fixture();
        let path = if dir {
            b"usr/share/empty".as_slice()
        } else {
            b"usr/share/file"
        };
        if dir {
            std::fs::create_dir(vol.join("rootfs/usr/share/empty")).unwrap();
        } else {
            std::fs::write(vol.join("rootfs/usr/share/file"), b"x").unwrap();
        }
        std::fs::set_permissions(
            vol.join("rootfs/usr/share"),
            std::os::unix::fs::PermissionsExt::from_mode(0o751),
        )
        .unwrap();
        ov.record_override(path, |o| o.mode = Some(0o700)).unwrap();
        let used = ov.overrides.usage;
        ov.overrides.usage.paths = MAX_META_ENTRIES;
        ov.overrides.usage.bytes = MAX_SNAPSHOT_BYTES as usize;
        let usr = root_lookup(&mut ov, b"usr").unwrap();
        let share = ov.lookup(usr.inode, b"share").unwrap();
        assert!(!vol.join("rootfs-upper/usr").exists());
        if dir {
            ov.rmdir(share.inode, b"empty").unwrap();
        } else {
            ov.unlink(share.inode, b"file").unwrap();
        }
        assert_eq!(ov.overrides.usage.paths, MAX_META_ENTRIES - 1);
        assert_eq!(
            ov.overrides.usage.bytes,
            MAX_SNAPSHOT_BYTES as usize - used.bytes
        );
        ov.record_override(b"usr/bin/tool", |o| o.mode = Some(0o640))
            .unwrap();
        drop(ov);
        let mut ov = Overlay::from_volume_dir(&vol).unwrap();
        assert_eq!(ov.overrides.usage.paths, 1);
        let usr = root_lookup(&mut ov, b"usr").unwrap();
        let share = ov.lookup(usr.inode, b"share").unwrap();
        assert_eq!(share.attr.st_mode & 0o7777, 0o751);
        assert_eq!(
            ov.getattr(share.inode, None).unwrap().0.st_mode & 0o7777,
            0o751
        );
        assert!(ov.lookup(share.inode, split_rel(path).unwrap().1).is_err());
        std::fs::remove_dir_all(vol).unwrap();
    }
}

#[test]
fn stale_preparations_reject_both_replacement_and_in_place_append() {
    let (vol, mut ov) = fixture();
    let fs = test_router(&vol);
    ov.record_override(b"etc/hosts", |o| o.mode = Some(0o600))
        .unwrap();
    let old = prepared_for_test(&vol);
    ov.compact_meta().unwrap();
    assert_eq!(
        fs.install_overlay(old, &vol).unwrap_err().raw_os_error(),
        Some(libc::ESTALE)
    );
    let old = prepared_for_test(&vol);
    ov.record_override(b"etc/hosts", |o| o.uid = Some(13))
        .unwrap();
    fs.state.lock().unwrap().overlay = Some(ov);
    fs.revoke_agent_state().unwrap();
    assert_eq!(
        fs.install_overlay(old, &vol).unwrap_err().raw_os_error(),
        Some(libc::ESTALE)
    );
    fs.install_overlay(prepared_for_test(&vol), &vol).unwrap();
    let guard = fs.state.lock().unwrap();
    assert_eq!(
        guard
            .overlay
            .as_ref()
            .unwrap()
            .overrides
            .get(b"etc/hosts")
            .unwrap()
            .unwrap()
            .uid,
        Some(13)
    );
    drop(guard);
    std::fs::remove_dir_all(vol).unwrap();
}

#[test]
fn create_trunc_ignores_mode_and_owner_on_existing_lower() {
    let (vol, mut ov) = fixture();
    let flags = (libc::O_CREAT | libc::O_WRONLY | libc::O_TRUNC) as u32;
    let root = ov.root_id;
    assert_eq!(
        ov.create(root, b"etc", 0o644, flags, 0, 0, 0)
            .err()
            .unwrap()
            .raw_os_error(),
        Some(libc::EISDIR)
    );
    let etc = ov.lookup(root, b"etc").unwrap();
    std::fs::set_permissions(
        vol.join("rootfs/etc/hosts"),
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();
    std::fs::write(vol.join("rootfs/etc/virtual"), b"secret").unwrap();
    ov.record_override(b"etc/virtual", |o| {
        o.mode = Some(0o600);
        o.uid = Some(17);
        o.gid = Some(21);
    })
    .unwrap();
    for (name, mode, uid, gid) in [
        (b"hosts".as_slice(), 0o666, 0, 0),
        (b"virtual", 0o660, 17, 21),
    ] {
        let (e, h, _) = ov
            .create(etc.inode, name, mode, flags, 0o022, 99, 98)
            .unwrap();
        assert_eq!(e.attr.st_size, 0);
        let st = ov.getattr(e.inode, h).unwrap().0;
        assert_eq!(
            (st.st_mode & 0o7777, st.st_uid, st.st_gid, st.st_size),
            (0o600, uid, gid, 0)
        );
    }
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    for p in [b"etc/hosts".as_slice(), b"etc/virtual"] {
        assert_eq!(ov.overrides.get(p).unwrap().unwrap().mode, Some(0o600));
    }
    std::fs::remove_dir_all(vol).unwrap();
}

#[test]
fn copy_up_quota_failure_cleans_both_temporary_paths() {
    let (vol, mut ov) = fixture();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let hosts = ov.lookup(etc.inode, b"hosts").unwrap();
    ov.overrides.usage.paths = MAX_META_ENTRIES;
    for result in [
        ov.ensure_upper(hosts.inode, false),
        ov.ensure_upper_for_rel(b"etc/hosts"),
    ] {
        assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::ENOSPC));
    }
    assert_eq!(
        std::fs::read_dir(vol.join("rootfs-upper/etc"))
            .unwrap()
            .count(),
        0
    );
    std::fs::remove_dir_all(vol).unwrap();
}

#[test]
fn rename_uses_merged_destination_and_never_redirects_an_opaque_source() {
    for target in [b"emptied".as_slice(), b"rebuilt", b"was-file"] {
        let (vol, mut ov) = fixture();
        let root = ov.root_id;
        if target == b"was-file" {
            std::fs::write(vol.join("rootfs/was-file"), b"x").unwrap();
            ov.unlink(root, target).unwrap();
        } else {
            let path = vol.join("rootfs").join(std::ffi::OsStr::from_bytes(target));
            std::fs::create_dir(&path).unwrap();
            std::fs::write(path.join("child"), b"x").unwrap();
            let dir = ov.lookup(root, target).unwrap();
            ov.unlink(dir.inode, b"child").unwrap();
            if target == b"rebuilt" {
                ov.rmdir(root, target).unwrap();
            }
        }
        if target != b"emptied" {
            ov.mkdir(root, target, 0o755, 0, 0, 0).unwrap();
        }
        ov.rename(root, b"etc", root, target, 0).unwrap();
        let mut ov = Overlay::from_volume_dir(&vol).unwrap();
        let dir = root_lookup(&mut ov, target).unwrap();
        ov.lookup(dir.inode, b"hosts").unwrap();
        assert!(ov.lookup(dir.inode, b"child").is_err());
        assert!(root_lookup(&mut ov, b"etc").is_err());
        let root = ov.root_id;
        ov.mkdir(root, b"etc", 0o700, 0, 0, 0).unwrap();
        ov.rename(root, b"etc", root, b"new", 0).unwrap();
        assert!(ov
            .overrides
            .get(b"new")
            .unwrap()
            .unwrap()
            .redirect
            .is_none());
        assert!(root_lookup(&mut ov, b"etc").is_err());
        let new = root_lookup(&mut ov, b"new").unwrap();
        assert!(ov.lookup(new.inode, b"hosts").is_err());
        assert_eq!(
            ov.unlink(new.inode, b"hosts").unwrap_err().raw_os_error(),
            Some(libc::ENOENT)
        );
        std::fs::remove_dir_all(vol).unwrap();
    }
}

#[test]
fn rename_and_mkdir_refusals_preserve_merged_namespace_and_wal() {
    let (vol, mut ov) = fixture();
    let root = ov.root_id;
    std::fs::write(vol.join("rootfs/file"), b"x").unwrap();
    ov.mkdir(root, b"empty", 0o700, 0, 0, 0).unwrap();
    let meta = vol.join("rootfs-upper/.sandswap-meta");
    let before = std::fs::read(&meta).unwrap();
    for (src, dst, flags, errno) in [
        (b"empty".as_slice(), b"etc".as_slice(), 0, libc::ENOTEMPTY),
        (b"empty", b"file", 0, libc::ENOTDIR),
        (b"file", b"empty", 0, libc::EISDIR),
        (b"etc", b"empty", libc::RENAME_NOREPLACE, libc::EEXIST),
    ] {
        assert_eq!(
            ov.rename(root, src, root, dst, flags)
                .unwrap_err()
                .raw_os_error(),
            Some(errno)
        );
    }
    // Reject a malformed marker after the old-name whiteout and WAL append.
    std::fs::create_dir(vol.join("rootfs-upper/.wh.blocked")).unwrap();
    assert_eq!(
        ov.rename(root, b"etc", root, b"blocked", 0)
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EINVAL)
    );
    assert!(!ov.has_whiteout(b"", b"etc"));
    assert!(ov.is_opaque(b"empty"));
    // The same malformed marker makes the last step of mkdir fail.
    assert!(ov.mkdir(root, b"blocked", 0o700, 0, 0, 0).is_err());
    assert!(!vol.join("rootfs-upper/blocked").exists());
    assert_eq!(std::fs::read(&meta).unwrap(), before);
    std::fs::remove_dir_all(vol).unwrap();
}

#[test]
fn indexed_field_updates_do_not_reprice_or_copy_unrelated_xattrs() {
    let (vol, mut ov) = fixture();
    for i in 0..64 {
        ov.record_xattr_set(b"hot", format!("user.x{i}").as_bytes(), &vec![0; 65500])
            .unwrap();
    }
    ov.record_override(b"hot", |o| o.mode = Some(0o640))
        .unwrap();
    ov.compact_meta().unwrap();
    let used = ov.overrides.usage;
    let id = ov.meta.metadata().unwrap().ino();
    let value = |ov: &Overlay| {
        ov.overrides.get(b"hot").unwrap().unwrap().xattrs[b"user.x0".as_slice()].as_ptr()
    };
    let addr = value(&ov);
    for i in 0..4096 {
        ov.record_override(b"hot", |o| o.mode = Some(0o600 + i % 2))
            .unwrap();
        assert_eq!(value(&ov), addr);
    }
    assert_eq!(ov.meta.metadata().unwrap().ino(), id);
    assert_eq!(ov.overrides.usage, used);
    assert!(ov.replay_work < 128 << 10);
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(ov.overrides.resident_pages(), 0);
    assert_eq!(ov.overrides.get(b"hot").unwrap().unwrap().mode, Some(0o601));
    assert_eq!(ov.overrides.usage, used);
    ov.compact_meta().unwrap();
    assert_eq!(ov.overrides.resident_pages(), 0);
    std::fs::remove_dir_all(vol).unwrap();
}

#[test]
fn upper_xattr_removal_recovers_bytes_list_counts_and_last_path() {
    let (vol, mut ov) = fixture();
    let (e, _, _) = ov
        .create(ov.root_id, b"upper", 0o660, libc::O_RDWR as u32, 0, 0, 0)
        .unwrap();
    let initial = ov.overrides.usage;
    for i in 0..100 {
        let name = format!("user.temporary{i}");
        ov.xattr_set(e.inode, name.as_bytes(), b"value", 0).unwrap();
        ov.xattr_set(e.inode, name.as_bytes(), b"", 0).unwrap();
        ov.xattr_remove(e.inode, name.as_bytes()).unwrap();
        assert_eq!(ov.overrides.usage, initial);
    }
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(ov.overrides.usage, initial);
    ov.compact_meta().unwrap();
    assert!(ov.overrides.get(b"upper").unwrap().is_none());
    std::fs::remove_dir_all(vol).unwrap();
}

#[test]
fn link_prices_all_fields_and_survives_log_and_snapshot_reload() {
    let (vol, mut ov) = fixture();
    let root = ov.root_id;
    let (e, _, _) = ov
        .create(root, b"src", 0o600, libc::O_RDWR as u32, 0, 12, 34)
        .unwrap();
    ov.record_xattr_set(b"src", b"user.data", &vec![7; MAX_XATTR_VALUE])
        .unwrap();
    ov.record_xattr_removed(b"src", b"user.masked").unwrap();
    ov.compact_meta().unwrap();
    let initial = ov.overrides.usage;
    for bytes in [false, true] {
        if bytes {
            ov.overrides.usage.bytes = MAX_SNAPSHOT_BYTES as usize - initial.bytes + 1;
        } else {
            ov.overrides.usage.xattrs = MAX_XATTR_BYTES - initial.xattrs + 1;
        }
        assert_eq!(
            ov.link(e.inode, root, b"dst").err().unwrap().raw_os_error(),
            Some(libc::ENOSPC)
        );
        assert!(!vol.join("rootfs-upper/dst").exists());
        ov.overrides.usage = initial;
    }
    ov.link(e.inode, root, b"dst").unwrap();
    for _ in 0..2 {
        let mut ov = Overlay::from_volume_dir(&vol).unwrap();
        assert_eq!(ov.overrides.usage.paths, 2);
        assert_eq!(ov.overrides.usage.bytes, 2 * initial.bytes);
        assert_eq!(ov.overrides.usage.xattrs, 2 * initial.xattrs);
        let dst = ov.overrides.get(b"dst").unwrap().unwrap();
        assert_eq!(
            (dst.mode, dst.uid, dst.gid),
            (Some(0o600), Some(12), Some(34))
        );
        assert_eq!(
            dst.xattrs[b"user.data".as_slice()],
            vec![7; MAX_XATTR_VALUE]
        );
        assert!(dst.xattr_removed.contains(b"user.masked".as_slice()));
        ov.compact_meta().unwrap();
    }
    std::fs::remove_dir_all(vol).unwrap();
}

#[test]
fn revoke_and_destroy_sync_only_dirty_logs_without_rewriting() {
    for (dirty, large, destroy) in [
        (true, true, false),
        (true, false, true),
        (false, true, true),
        (false, true, false),
        (true, true, true),
    ] {
        let (vol, mut ov) = fixture();
        let fs = test_router(&vol);
        let path = vol.join("rootfs-upper/.sandswap-meta");
        for i in 0..if large { 3 } else { 1 } {
            ov.record_xattr_set(
                b"etc/hosts",
                format!("user.x{i}").as_bytes(),
                &vec![9; 65536],
            )
            .unwrap();
        }
        if !dirty {
            ov = Overlay::from_volume_dir(&vol).unwrap();
        }
        assert_eq!(ov.meta_appended >= 128 << 10, large);
        let bytes = std::fs::read(&path).unwrap();
        let id = ov.meta.metadata().unwrap().ino();
        // A sync on /dev/null returns EINVAL. Check the shared health flag
        // after the hook has dropped its only reference to the overlay.
        let health = ov.overrides.health.clone();
        ov.meta = File::open("/dev/null").unwrap();
        fs.state.lock().unwrap().overlay = Some(ov);
        if destroy {
            fs.destroy();
        } else {
            assert_eq!(fs.revoke_agent_state().is_err(), dirty);
        }
        assert_eq!(health.check().is_err(), dirty);
        assert_eq!(std::fs::metadata(&path).unwrap().ino(), id);
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        std::fs::remove_dir_all(vol).unwrap();
    }
}

#[test]
fn fuse_fsync_latches_metadata_error_only_for_its_own_activation() {
    let (vol, mut ov) = fixture();
    let fs = test_router(&vol);
    let (e, h, _) = ov
        .create(ov.root_id, b"file", 0o600, libc::O_RDWR as u32, 0, 0, 0)
        .unwrap();
    let real = std::mem::replace(&mut ov.meta, File::open("/dev/null").unwrap());
    fs.state.lock().unwrap().overlay = Some(ov);
    let ctx = Context {
        uid: 0,
        gid: 0,
        pid: 0,
    };
    let handle = OVL_BIT | h.unwrap();
    assert_eq!(
        fs.fsync(ctx, e.inode, false, handle)
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EINVAL)
    );
    {
        let mut state = fs.state.lock().unwrap();
        let ov = state.overlay.as_mut().unwrap();
        ov.meta = real;
        assert_eq!(
            ov.sync_meta().unwrap_err().raw_os_error(),
            Some(libc::EINVAL)
        );
        assert!(ov
            .record_override(b"file", |o| o.mode = Some(0o777))
            .is_err());
    }
    assert_eq!(
        fs.fsync(ctx, e.inode, true, handle)
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EINVAL)
    );
    assert!(fs.revoke_agent_state().is_err());
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    ov.sync_meta().unwrap();
    std::fs::remove_dir_all(vol).unwrap();
}

#[test]
fn rollback_after_checkpoint_and_failed_truncate_are_distinct() {
    let (vol, mut ov) = fixture();
    ov.record_override(b"file", |o| o.uid = Some(17)).unwrap();
    let old = ov.meta.metadata().unwrap().ino();
    ov.replay_work = MAX_REPLAY_WORK;
    let payload = wal_delete(b"file");
    assert_eq!(
        ov.with_meta(&payload, |_| Err::<(), _>(einval()))
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EINVAL)
    );
    assert_ne!(old, ov.meta.metadata().unwrap().ino());
    assert_eq!(ov.meta_appended, 0);
    let fresh = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(fresh.overrides.get(b"file").unwrap().unwrap().uid, Some(17));
    assert_eq!(fresh.meta_appended, 0);
    // A shrink seal allows the append but makes rollback fail deterministically.
    let fd = unsafe { libc::memfd_create(b"wal\0".as_ptr().cast(), libc::MFD_ALLOW_SEALING) };
    assert!(fd >= 0);
    ov.meta = unsafe { File::from_raw_fd(fd) };
    assert_eq!(
        unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, libc::F_SEAL_SHRINK) },
        0
    );
    assert_eq!(
        ov.with_meta(&payload, |_| Err::<(), _>(einval()))
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EPERM)
    );
    assert_eq!(
        ov.check_meta().unwrap_err().raw_os_error(),
        Some(libc::EPERM)
    );
    assert!(ov.overrides.get(b"file").unwrap().is_some());
    std::fs::remove_dir_all(vol).unwrap();
}

fn tree_frame(op: u8, src: &[u8], dst: &[u8]) -> Vec<u8> {
    let mut p = vec![op];
    put_bytes(&mut p, src);
    put_bytes(&mut p, dst);
    if op == WAL_MOVE {
        put_bytes(&mut p, b"");
        put_u32(&mut p, u32::MAX);
    }
    p
}

#[test]
fn multipage_move_replaces_destination_and_delete_reaches_empty_index() {
    let (vol, mut ov) = fixture();
    for i in 0..780 {
        ov.record_override(format!("src/{i:04}").as_bytes(), |o| o.mode = Some(0o600))
            .unwrap();
    }
    let source = ov.overrides.usage;
    ov.record_xattr_set(b"dst/sub", b"user.k", b"remove")
        .unwrap();
    ov.compact_meta().unwrap();
    assert_eq!(ov.overrides.resident_pages(), 0);
    ov.record_override(b"0", |o| o.uid = Some(42)).unwrap();
    ov.record_override(b"a", |o| o.uid = Some(99)).unwrap();
    ov.compact_meta().unwrap();
    ov.with_meta(&tree_frame(WAL_MOVE, b"src", b"dst"), |_| Ok(()))
        .unwrap();
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(ov.overrides.usage.paths, source.paths + 2);
    assert_eq!(ov.overrides.usage.xattrs, 0);
    assert_eq!(ov.overrides.get(b"0").unwrap().unwrap().uid, Some(42));
    assert!(ov.overrides.get(b"dst/sub").unwrap().is_none());
    for i in [0, 255, 256, 511, 779] {
        assert_eq!(
            ov.overrides
                .get(format!("dst/{i:04}").as_bytes())
                .unwrap()
                .unwrap()
                .mode,
            Some(0o600)
        );
    }
    ov.compact_meta().unwrap();
    assert_eq!(ov.overrides.resident_pages(), 0);
    for p in [b"dst".as_slice(), b"a", b"0"] {
        ov.with_meta(&wal_delete(p), |_| Ok(())).unwrap();
    }
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(ov.overrides.usage, metadata::Usage::default());
    ov.compact_meta().unwrap();
    assert_eq!(
        ov.meta.metadata().unwrap().len(),
        META_HEADER_LEN as u64 + 4
    );
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(ov.overrides.usage, metadata::Usage::default());
    std::fs::remove_dir_all(vol).unwrap();
}

#[test]
fn invalid_tree_and_field_frames_fail_with_valid_checksums() {
    let (vol, mut ov) = fixture();
    let path = vol.join("rootfs-upper/.sandswap-meta");
    let mut long = b"x/".to_vec();
    long.resize(MAX_PATH_LEN, b'y');
    ov.record_override(&long, |o| o.mode = Some(0o600)).unwrap();
    let e = ov
        .with_meta(&tree_frame(WAL_MOVE, b"x", b"longer"), |_| Ok(()))
        .unwrap_err();
    assert_eq!(e.raw_os_error(), Some(libc::ENAMETOOLONG));
    ov.record_override(b"", |o| o.uid = Some(17)).unwrap();
    let delete_root = wal_delete(b"");
    expect_errno(ov.with_meta(&delete_root, |_| Ok(())), libc::EINVAL);
    assert_eq!(ov.overrides.get(b"").unwrap().unwrap().uid, Some(17));
    assert!(ov.overrides.get(&long).unwrap().is_some());
    let mut frames = vec![delete_root];
    for op in [WAL_MOVE, WAL_LINK] {
        for (a, b) in [
            (b"x".as_slice(), b"x".as_slice()),
            (b"x", b"x/c"),
            (b"x/c", b"x"),
            (b"", b"x"),
            (b"x", b""),
        ] {
            let frame = tree_frame(op, a, b);
            assert_eq!(
                ov.overrides.prepare(&frame).err().unwrap().raw_os_error(),
                Some(libc::EINVAL)
            );
            frames.push(frame);
        }
        let valid = tree_frame(op, b"x", b"y");
        for n in 1..valid.len() {
            frames.push(valid[..n].to_vec());
        }
        frames.push([valid.as_slice(), b"extra"].concat());
    }
    let mut forget = wal_xattr_remove(b"missing", b"user.x");
    forget[0] = metadata::WAL_FORGET_XATTR;
    frames.push(forget);
    let mut replace = wal_meta(
        b"missing",
        &Override {
            mode: Some(0o600),
            ..Default::default()
        },
    );
    replace[0] = metadata::WAL_REPLACE_META;
    frames.push(replace);
    for frame in frames {
        let mut buf = metadata::indexed_header(0, 0, &[]).to_vec();
        buf.extend(encode_meta_frame(&frame));
        std::fs::write(&path, &buf).unwrap();
        assert!(Overlay::from_volume_dir(&vol).is_err());
    }
    std::fs::remove_dir_all(vol).unwrap();
}

#[test]
fn indexed_parser_checks_descriptors_keys_and_totals_beyond_crc() {
    let (vol, _) = fixture();
    let path = vol.join("rootfs-upper/.sandswap-meta");
    let load = |index: &[u8], count: u32, body: &[u8]| {
        let mut data =
            metadata::indexed_header((index.len() + body.len()) as u64, count, index).to_vec();
        data.extend(index);
        data.extend(body);
        std::fs::write(&path, &data).unwrap();
        Overlay::from_volume_dir(&vol)
    };
    for n in [0u32, 3, 5, u32::MAX] {
        assert!(load(&n.to_le_bytes(), 0, &[]).is_err());
    }
    assert!(load(&4u32.to_le_bytes(), 0, b"x").is_err());
    assert!(load(&4u32.to_le_bytes(), 0, b"").is_ok());
    let field = Override {
        mode: Some(0o640),
        ..Default::default()
    };
    let mut first = Vec::new();
    let mut last = Vec::new();
    for i in 0..256 {
        encode_snapshot_entry(&mut first, format!("k{i:03}").as_bytes(), &field);
    }
    encode_snapshot_entry(&mut last, b"k256", &field);
    let descriptor = |first: &[u8], data: &[u8], len: u32, xa: u32| {
        let mut d = Vec::new();
        put_bytes(&mut d, first);
        for v in [len, xa, crc32_ieee(data)] {
            put_u32(&mut d, v);
        }
        d
    };
    let indexed = |data: &[u8], next: &[u8], len: u32, xa: u32| {
        let mut index = vec![0; 4];
        index.extend(descriptor(b"k000", data, len, xa));
        index.extend(descriptor(next, &last, last.len() as u32, 0));
        let n = index.len() as u32;
        index[..4].copy_from_slice(&n.to_le_bytes());
        load(&index, 257, &[data, last.as_slice()].concat())
    };
    let len = first.len() as u32;
    for (next, l, xa) in [
        (b"k000".as_slice(), len, 0),
        (b"../a", len, 0),
        (b"k256", u32::MAX, 0),
        (b"k256", len, MAX_XATTR_BYTES as u32 + 1),
        (b"k256", len - 1, 0),
    ] {
        assert!(indexed(&first, next, l, xa).is_err());
    }
    for (key, xa) in [(b"k000".as_slice(), 0), (b"k256", 0), (b"k001", 1)] {
        let mut data = first.clone();
        data[17..21].copy_from_slice(key);
        let ov = indexed(&data, b"k256", len, xa).unwrap();
        assert!(ov.overrides.get(b"k000").is_err());
        assert!(ov.sync_meta().is_err());
    }
    let ov = indexed(&first, b"k256", len, 0).unwrap();
    assert_eq!(ov.overrides.resident_pages(), 0);
    let mut forged = wal_meta(
        b"k123",
        &Override {
            uid: Some(99),
            ..Default::default()
        },
    );
    forged[0] = metadata::WAL_REPLACE_META;
    (&ov.meta).write_all(&encode_meta_frame(&forged)).unwrap();
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(ov.overrides.resident_pages(), 0);
    assert!(ov.overrides.get(b"k123").is_err());
    assert!(ov.sync_meta().is_err());
    std::fs::remove_dir_all(vol).unwrap();
}

#[test]
fn bounded_move_replay_refuses_excessive_work_even_with_a_small_wal() {
    let (vol, mut ov) = fixture();
    for i in 0..32 {
        ov.record_xattr_set(
            b"x",
            format!("user.v{i}").as_bytes(),
            &vec![1; MAX_XATTR_VALUE],
        )
        .unwrap();
    }
    ov.compact_meta().unwrap();
    let mut frames = Vec::new();
    for i in 0..65 {
        let (a, b) = if i % 2 == 0 {
            (b"x", b"y")
        } else {
            (b"y", b"x")
        };
        frames.extend(encode_meta_frame(&tree_frame(WAL_MOVE, a, b)));
    }
    ov.meta.write_all(&frames).unwrap();
    let e = Overlay::from_volume_dir(&vol).err().unwrap();
    assert!(e.to_string().contains("excessive metadata WAL work"));
    std::fs::remove_dir_all(vol).unwrap();
}

#[test]
fn ieee_crc_matches_bytewise_calculation_at_every_alignment_and_tail() {
    assert_eq!(crc32_ieee(b"123456789"), 0xcbf43926);
    let data: Vec<u8> = (0..2048).map(|i| (i * 31) as u8).collect();
    let table = make_crc32_table();
    for offset in 0..8 {
        let mut crc = u32::MAX;
        for (n, &b) in data[offset..].iter().enumerate() {
            crc = table[(crc as u8 ^ b) as usize] ^ (crc >> 8);
            assert_eq!(crc32_ieee(&data[offset..=offset + n]), !crc);
        }
    }
}

#[track_caller]
fn expect_errno<T>(result: io::Result<T>, expected: i32) {
    assert_eq!(
        result.err().expect("operation succeeded").raw_os_error(),
        Some(expected)
    );
}

#[test]
fn failed_copy_up_preserves_file_and_directory_whiteouts() {
    let (vol, mut ov) = fixture();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    ov.unlink(etc.inode, b"hosts").unwrap();
    let upper = vol.join("rootfs-upper");
    std::fs::write(upper.join(".wh.usr"), b"").unwrap();
    let before = std::fs::read(upper.join(".sandswap-meta")).unwrap();
    ov.overrides.usage.paths = MAX_META_ENTRIES;
    for rel in [b"etc/hosts".as_slice(), b"usr"] {
        expect_errno(ov.ensure_upper_for_rel(rel), libc::ENOSPC);
        expect_errno(stat_at(&ov.upper, rel), libc::ENOENT);
    }
    assert!(upper.join("etc/.wh.hosts").exists());
    assert!(upper.join(".wh.usr").exists());
    expect_errno(ov.lookup(etc.inode, b"hosts"), libc::ENOENT);
    expect_errno(root_lookup(&mut ov, b"usr"), libc::ENOENT);
    assert_eq!(std::fs::read(upper.join(".sandswap-meta")).unwrap(), before);
}

#[test]
fn malformed_whiteout_rolls_back_created_objects_and_wal() {
    let (vol, mut ov) = fixture();
    let root = ov.root_id;
    let (src, _, _) = ov
        .create(root, b"src", 0o600, libc::O_RDWR as u32, 0, 1, 2)
        .unwrap();
    let upper = vol.join("rootfs-upper");
    std::fs::create_dir(upper.join(".wh.blocked")).unwrap();
    let before = std::fs::read(upper.join(".sandswap-meta")).unwrap();
    let usage = ov.overrides.usage.paths;
    let target = CString::new("src").unwrap();
    for op in 0..4 {
        let result = match op {
            0 => ov
                .create(root, b"blocked", 0o600, libc::O_RDWR as u32, 0, 1, 2)
                .map(|r| r.0),
            1 => ov.symlink(root, b"blocked", &target, 1, 2),
            2 => ov.mknod(root, b"blocked", libc::S_IFREG | 0o600, 0, 0, 1, 2),
            _ => ov.link(src.inode, root, b"blocked"),
        };
        expect_errno(result, libc::EISDIR);
        expect_errno(stat_at(&ov.upper, b"blocked"), libc::ENOENT);
        assert!(upper.join(".wh.blocked").is_dir());
        assert_eq!(ov.overrides.usage.paths, usage);
        assert_eq!(std::fs::read(upper.join(".sandswap-meta")).unwrap(), before);
    }
}

#[test]
fn temp_collision_and_failed_cleanup_keep_primary_error() {
    use std::ffi::OsStr;
    let (vol, ov) = fixture();
    let upper = vol.join("rootfs-upper");
    let mut stale = None;
    let (tmp, _) = reserve_temp(b"file", |name| {
        if stale.is_none() {
            stale = Some(name.to_vec());
            std::fs::write(upper.join(OsStr::from_bytes(name)), b"stale")?;
        }
        open_in_root(
            &ov.upper,
            name,
            libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY,
            Some(0o600),
        )
    })
    .unwrap();
    let stale = stale.unwrap();
    assert_ne!(tmp, stale);
    assert_eq!(
        std::fs::read(upper.join(OsStr::from_bytes(&stale))).unwrap(),
        b"stale"
    );
    expect_errno(
        with_whiteout(&ov.upper, b"", b"hidden", true, || {
            std::fs::remove_file(upper.join(".wh.hidden"))?;
            Err(einval())
        }),
        libc::EINVAL,
    );
    std::fs::write(upper.join("dest"), b"old").unwrap();
    expect_errno(
        with_staged_entry(&ov.upper, Some(b"dest"), false, || {
            std::fs::write(upper.join("dest"), b"other")?;
            Err(einval())
        }),
        libc::EINVAL,
    );
    assert_eq!(std::fs::read(upper.join("dest")).unwrap(), b"other");
}

#[test]
fn unlinked_setattr_only_changes_the_matching_open_file() {
    let (vol, mut ov) = fixture();
    let root = ov.root_id;
    let flags = libc::O_RDWR as u32;
    let (old, handle, _) = ov.create(root, b"file", 0o600, flags, 0, 10, 11).unwrap();
    ov.unlink(root, b"file").unwrap();
    let (new, other, _) = ov.create(root, b"file", 0o640, flags, 0, 20, 21).unwrap();
    assert_ne!(old.inode, new.inode);
    let meta = vol.join("rootfs-upper/.sandswap-meta");
    let before = std::fs::read(&meta).unwrap();
    let mut attr = old.attr;
    attr.st_mode = 0o400;
    attr.st_uid = 42;
    attr.st_size = 7;
    attr.st_mtime = 1234567;
    let valid = SetattrValid::MODE | SetattrValid::UID | SetattrValid::SIZE | SetattrValid::MTIME;
    expect_errno(ov.setattr(old.inode, attr, None, valid), libc::ENOENT);
    expect_errno(ov.setattr(old.inode, attr, other, valid), libc::EBADF);
    expect_errno(ov.ensure_upper(old.inode, false), libc::ENOENT);
    expect_errno(ov.link(old.inode, root, b"other"), libc::ENOENT);
    let st = ov.setattr(old.inode, attr, handle, valid).unwrap().0;
    assert_eq!((st.st_mode & 0o7777, st.st_uid, st.st_gid), (0o400, 42, 11));
    assert_eq!((st.st_size, st.st_mtime), (7, 1234567));
    let st = ov.getattr(new.inode, other).unwrap().0;
    assert_eq!(
        (st.st_mode & 0o7777, st.st_uid, st.st_gid, st.st_size),
        (0o640, 20, 21, 0)
    );
    assert_eq!(std::fs::read(meta).unwrap(), before);
}

#[test]
fn deleted_lower_handle_cannot_change_template_times() {
    let (vol, mut ov) = fixture();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let entry = ov.lookup(etc.inode, b"hosts").unwrap();
    let (handle, _) = ov.open_file(entry.inode, libc::O_RDONLY as u32).unwrap();
    ov.unlink(etc.inode, b"hosts").unwrap();
    expect_errno(
        ov.setattr(entry.inode, entry.attr, handle, SetattrValid::MTIME_NOW),
        libc::EROFS,
    );
    let st = std::fs::metadata(vol.join("rootfs/etc/hosts")).unwrap();
    assert_eq!(
        (st.mtime(), st.mtime_nsec()),
        (entry.attr.st_mtime, entry.attr.st_mtime_nsec)
    );
}

#[test]
fn deleted_parents_and_symlinks_do_not_resolve_recreated_paths() {
    let (_, mut ov) = fixture();
    let root = ov.root_id;
    let link = root_lookup(&mut ov, b"bin").unwrap();
    ov.unlink(root, b"bin").unwrap();
    ov.symlink(root, b"bin", &CString::new("etc").unwrap(), 1, 1)
        .unwrap();
    expect_errno(ov.readlink(link.inode), libc::ENOENT);
    let dir = ov.mkdir(root, b"dir", 0o755, 0, 1, 2).unwrap().inode;
    ov.rmdir(root, b"dir").unwrap();
    let replacement = ov.mkdir(root, b"dir", 0o755, 0, 1, 2).unwrap().inode;
    ov.mkdir(replacement, b"child", 0o755, 0, 1, 2).unwrap();
    expect_errno(ov.opendir(dir), libc::ENOENT);
    expect_errno(ov.lookup(dir, b"child"), libc::ENOENT);
    expect_errno(ov.rmdir(dir, b"child"), libc::ENOENT);
    expect_errno(ov.mkdir(dir, b"child2", 0o755, 0, 1, 2), libc::ENOENT);
    expect_errno(ov.rename(dir, b"child", root, b"new", 0), libc::ENOENT);
    expect_errno(ov.rename(root, b"bin", dir, b"new", 0), libc::ENOENT);
    ov.lookup(replacement, b"child").unwrap();
}

#[test]
fn rename_over_detaches_destination_with_saved_attributes() {
    let (_, mut ov) = fixture();
    let root = ov.root_id;
    let flags = libc::O_RDWR as u32;
    let (dst, handle, _) = ov
        .create(root, b"destination", 0o640, flags, 0, 10, 11)
        .unwrap();
    file_of(&ov, handle.unwrap()).set_len(15).unwrap();
    let (src, _, _) = ov.create(root, b"source", 0o600, flags, 0, 20, 21).unwrap();
    ov.rename(root, b"source", root, b"destination", 0).unwrap();
    let old = ov.getattr(dst.inode, handle).unwrap().0;
    assert_eq!(
        (old.st_uid, old.st_gid, old.st_mode & 0o7777, old.st_size),
        (10, 11, 0o640, 15)
    );
    expect_errno(ov.getattr(dst.inode, None), libc::ENOENT);
    let mut attr = old;
    attr.st_size = 9;
    ov.setattr(dst.inode, attr, handle, SetattrValid::SIZE)
        .unwrap();
    assert_eq!(file_of(&ov, handle.unwrap()).metadata().unwrap().len(), 9);
    let entry = root_lookup(&mut ov, b"destination").unwrap();
    assert_eq!(entry.inode, src.inode);
    assert_eq!(
        (entry.attr.st_uid, entry.attr.st_gid, entry.attr.st_size),
        (20, 21, 0)
    );
}

#[test]
fn rename_cached_lower_file_refreshes_layer_flags_before_lookup() {
    for existing in [false, true] {
        let (vol, mut ov) = fixture();
        let etc = root_lookup(&mut ov, b"etc").unwrap();
        let src = ov.lookup(etc.inode, b"hosts").unwrap();
        if existing {
            std::fs::write(vol.join("rootfs/etc/target"), b"x").unwrap();
        }
        ov.rename(etc.inode, b"hosts", etc.inode, b"target", 0)
            .unwrap();
        let ino = ov.inode(src.inode).unwrap();
        assert!(ino.in_upper);
        assert_eq!(ino.in_lower, existing);
        assert_eq!(
            ov.getattr(src.inode, None).unwrap().0.st_size,
            src.attr.st_size
        );
        ov.unlink(etc.inode, b"target").unwrap();
        expect_errno(ov.lookup(etc.inode, b"target"), libc::ENOENT);
    }
}

#[test]
fn lower_setattr_applies_both_size_and_explicit_times() {
    let (_, mut ov) = fixture();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let entry = ov.lookup(etc.inode, b"hosts").unwrap();
    let mut attr = entry.attr;
    attr.st_size = 2;
    attr.st_atime = 1234567;
    attr.st_mtime = 2345678;
    let valid = SetattrValid::SIZE | SetattrValid::ATIME | SetattrValid::MTIME;
    let st = ov.setattr(entry.inode, attr, None, valid).unwrap().0;
    assert_eq!(
        (st.st_size, st.st_atime, st.st_mtime),
        (2, 1234567, 2345678)
    );
}

#[test]
fn merged_directory_getattr_survives_missing_lower_ancestors() {
    let (vol, mut ov) = fixture();
    ensure_upper_dir(&mut ov, b"usr/bin").unwrap();
    let usr = root_lookup(&mut ov, b"usr").unwrap();
    let bin = ov.lookup(usr.inode, b"bin").unwrap();
    assert!(ov.inode(bin.inode).unwrap().in_lower);
    std::fs::rename(vol.join("rootfs/usr"), vol.join("rootfs/other")).unwrap();
    ov.getattr(bin.inode, None).unwrap();
    std::fs::write(vol.join("rootfs/usr"), b"plain file").unwrap();
    ov.getattr(bin.inode, None).unwrap();
}

#[test]
fn dirty_sync_error_fails_both_kinds_of_switch_before_install() {
    // Use real dirty overlay state. Only bypass the mount-type check on
    // the incoming fixture, which is an ordinary temporary directory.
    struct TestSwitch(SandswapFs);
    impl FileSystem for TestSwitch {
        type Inode = u64;
        type Handle = u64;
        type DirIter = VecDirIter;

        fn revoke_agent_state(&self) -> io::Result<()> {
            self.0.revoke_agent_state()
        }

        fn prepare_overlay(&self, dir: &Path) -> io::Result<Arc<PreparedOverlay>> {
            Ok(prepared_for_test(dir))
        }

        fn install_overlay(&self, _: Arc<PreparedOverlay>, _: &Path) -> io::Result<()> {
            panic!("installed an overlay after failed sync");
        }
    }
    let (incoming, _) = fixture();
    for overlay in [false, true] {
        let (vol, mut ov) = fixture();
        let fs = test_router(&vol);
        ov.record_override(b"etc/hosts", |o| o.uid = Some(123))
            .unwrap();
        ov.meta = File::open("/dev/null").unwrap();
        let health = ov.overrides.health.clone();
        fs.state.lock().unwrap().overlay = Some(ov);
        let server = crate::server::Server::new(TestSwitch(fs), &[], None).unwrap();
        let result = if overlay {
            server.update_filter_with_overlay_cancellable(&[], None, &incoming, None)
        } else {
            server.update_filter(&[], None)
        };
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("revocation failed"));
        assert!(health.check().is_err());
    }
}

#[test]
fn merged_move_into_opaque_parent_keeps_origin_and_hides_destination() {
    use std::os::unix::fs::PermissionsExt;

    for mode in [0o755, 0o700] {
        let (vol, mut ov) = fixture();
        let root = ov.root_id;
        let lower = vol.join("rootfs");
        let usr = lower.join("usr");
        std::fs::set_permissions(&usr, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = CString::new(usr.as_os_str().as_bytes()).unwrap();
        let has_xattr = unsafe {
            libc::setxattr(
                path.as_ptr(),
                b"user.origin\0".as_ptr().cast(),
                b"usr".as_ptr().cast(),
                3,
                0,
            )
        } == 0;
        let src = ov.lookup(root, b"usr").unwrap().inode;
        ov.create(src, b"upper", 0o600, libc::O_RDWR as u32, 0, 0, 0)
            .unwrap();
        if mode == 0o700 {
            ov.record_override(b"usr", |o| o.mode = Some(mode)).unwrap();
        }
        let opaque = ov.mkdir(root, b"opaque", 0o755, 0, 0, 0).unwrap().inode;
        // Simulate content hidden by the opaque parent, including a
        // same-name directory which must never supply the moved children.
        std::fs::create_dir_all(lower.join("opaque/moved")).unwrap();
        std::fs::write(lower.join("opaque/moved/unrelated"), b"x").unwrap();
        std::fs::write(lower.join("opaque/hidden"), b"x").unwrap();
        assert_eq!(ov.getattr(src, None).unwrap().0.st_mode & 0o7777, mode);
        ov.rename(root, b"usr", opaque, b"moved", 0).unwrap();
        assert_eq!(ov.getattr(src, None).unwrap().0.st_mode & 0o7777, mode);
        for reload in [false, true] {
            if reload {
                ov = Overlay::from_volume_dir(&vol).unwrap();
            }
            let parent = root_lookup(&mut ov, b"opaque").unwrap().inode;
            expect_errno(ov.lookup(parent, b"hidden"), libc::ENOENT);
            expect_errno(root_lookup(&mut ov, b"usr"), libc::ENOENT);
            let moved = ov.lookup(parent, b"moved").unwrap();
            assert_eq!(moved.attr.st_mode & 0o7777, mode);
            assert!(ov.inode(moved.inode).unwrap().in_lower);
            let dh = ov.opendir(moved.inode).unwrap();
            let entries = ov.readdir(dh, 0).unwrap();
            let listed = |name: &[u8]| entries.entries.iter().any(|e| e.name.to_bytes() == name);
            assert!(listed(b"bin") && listed(b"upper") && !listed(b"unrelated"));
            ov.lookup(moved.inode, b"bin").unwrap();
            ov.lookup(moved.inode, b"upper").unwrap();
            expect_errno(ov.lookup(moved.inode, b"unrelated"), libc::ENOENT);
            if has_xattr {
                assert!(
                    matches!(ov.xattr_get(moved.inode, b"user.origin", 3).unwrap(),
                    GetxattrReply::Value(v) if v == b"usr")
                );
            }
        }
        // Moving out over another lower directory must keep the original
        // redirect, even though the old parent hides its native lower.
        std::fs::create_dir(lower.join("again")).unwrap();
        let parent = root_lookup(&mut ov, b"opaque").unwrap().inode;
        ov.rename(parent, b"moved", ov.root_id, b"again", 0)
            .unwrap();
        let mut ov = Overlay::from_volume_dir(&vol).unwrap();
        let dir = root_lookup(&mut ov, b"again").unwrap();
        assert_eq!(dir.attr.st_mode & 0o7777, mode);
        ov.lookup(dir.inode, b"bin").unwrap();
        ov.lookup(dir.inode, b"upper").unwrap();
        let parent = root_lookup(&mut ov, b"opaque").unwrap().inode;
        expect_errno(ov.lookup(parent, b"moved"), libc::ENOENT);
        std::fs::remove_dir_all(vol).unwrap();
    }
}

thread_local! {
    static COPY_BUDGET: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

// Count actual bytes in both copy paths. Stop at the first unexpected
// chunk so a regression never materializes a multi-GiB sparse test file.
pub(super) fn charge_copy(bytes: u64) {
    COPY_BUDGET.with(|budget| {
        if let Some(left) = budget.get() {
            budget.set(Some(
                left.checked_sub(bytes).expect("unexpected copy-up data"),
            ));
        }
    });
}

#[test]
fn lower_combined_setattr_zero_skips_all_data_and_persists_fields() {
    use std::os::unix::fs::PermissionsExt;

    for change in [
        SetattrValid::MODE,
        SetattrValid::UID | SetattrValid::GID,
        SetattrValid::MODE | SetattrValid::MTIME | SetattrValid::ATIME,
    ] {
        let (vol, mut ov) = fixture();
        let lower = vol.join("rootfs/etc/hosts");
        let size = 10u64 << 30;
        File::options()
            .write(true)
            .open(&lower)
            .unwrap()
            .set_len(size)
            .unwrap();
        std::fs::set_permissions(&lower, std::fs::Permissions::from_mode(0o644)).unwrap();
        let etc = root_lookup(&mut ov, b"etc").unwrap();
        let file = ov.lookup(etc.inode, b"hosts").unwrap();
        let mut attr = file.attr;
        attr.st_size = 0;
        attr.st_mode = 0o600;
        attr.st_uid = 17;
        attr.st_gid = 30;
        attr.st_mtime = 123456;
        attr.st_atime = 654321;
        COPY_BUDGET.with(|b| b.set(Some(0)));
        let result = ov.setattr(file.inode, attr, None, SetattrValid::SIZE | change);
        COPY_BUDGET.with(|b| assert_eq!(b.replace(None), Some(0)));
        let st = result.unwrap().0;
        let fields = ov.overrides.get(b"etc/hosts").unwrap().unwrap();
        let single = encode_meta_frame(&wal_meta(b"etc/hosts", fields));
        assert_eq!(ov.meta_appended, single.len() as u64);
        let mut fresh = Overlay::from_volume_dir(&vol).unwrap();
        let dir = root_lookup(&mut fresh, b"etc").unwrap();
        let reloaded = fresh.lookup(dir.inode, b"hosts").unwrap();
        for st in [st, reloaded.attr] {
            assert_eq!(st.st_size, 0);
            if change.contains(SetattrValid::MODE) {
                assert_eq!(st.st_mode & 0o7777, 0o600);
            } else {
                assert_eq!(st.st_mode & 0o7777, 0o644);
                assert_eq!((st.st_uid, st.st_gid), (17, 30));
            }
            if change.contains(SetattrValid::MTIME) {
                assert_eq!((st.st_mtime, st.st_atime), (123456, 654321));
            }
        }
        assert_eq!(std::fs::metadata(lower).unwrap().len(), size);
        std::fs::remove_dir_all(vol).unwrap();
    }
}

#[test]
fn lower_combined_setattr_refusals_leave_data_and_wal_unchanged() {
    for failure in [libc::ENOSPC, libc::EBADF, libc::EINVAL] {
        let (vol, mut ov) = fixture();
        let path = vol.join("rootfs-upper/.sandswap-meta");
        ov.record_override(b"etc", |o| o.uid = Some(77)).unwrap();
        let dir = root_lookup(&mut ov, b"etc").unwrap().inode;
        let file = ov.lookup(dir, b"hosts").unwrap();
        let before = std::fs::read(&path).unwrap();
        let mut attr = file.attr;
        attr.st_size = 0;
        attr.st_mode = 0o600;
        attr.st_uid = 31;
        let mut valid = SetattrValid::SIZE | SetattrValid::MODE | SetattrValid::UID;
        match failure {
            libc::ENOSPC => {
                // Enough room to copy up the mode, but not the UID.
                ov.overrides.usage.bytes =
                    MAX_SNAPSHOT_BYTES as usize - (5 + b"etc/hosts".len() + 4);
            }
            libc::EBADF => ov.meta = File::open(&path).unwrap(),
            _ => {
                // Fail while setting the temporary file's timestamps after append.
                valid |= SetattrValid::MTIME;
                attr.st_mtime_nsec = 1_000_000_000;
            }
        }
        let usage = ov.overrides.usage;
        expect_errno(ov.setattr(file.inode, attr, None, valid), failure);
        assert_eq!(ov.overrides.usage, usage);
        assert!(!ov.inode(file.inode).unwrap().in_upper);
        assert_eq!(std::fs::read(path).unwrap(), before);
        assert_eq!(
            std::fs::read_dir(vol.join("rootfs-upper/etc"))
                .unwrap()
                .count(),
            0
        );
        let mut fresh = Overlay::from_volume_dir(&vol).unwrap();
        let dir = root_lookup(&mut fresh, b"etc").unwrap().inode;
        let original = fresh.lookup(dir, b"hosts").unwrap();
        assert_eq!(original.attr.st_uid, file.attr.st_uid);
        assert_eq!(original.attr.st_mode, file.attr.st_mode);
        let (h, _) = fresh
            .open_file(original.inode, libc::O_RDONLY as u32)
            .unwrap();
        assert_eq!(
            read_file(file_of(&fresh, h.unwrap())),
            b"127.0.0.1 localhost\n"
        );
        std::fs::remove_dir_all(vol).unwrap();
    }
}

#[test]
fn lower_resize_copies_only_retained_bytes_and_zero_fills_growth() {
    let data = b"127.0.0.1 localhost\n";
    for size in [3, data.len() + 40] {
        let (vol, mut ov) = fixture();
        let dir = root_lookup(&mut ov, b"etc").unwrap().inode;
        let entry = ov.lookup(dir, b"hosts").unwrap();
        ov.record_override(b"etc/hosts", |o| o.mode = Some(0o400))
            .unwrap();
        let mut attr = entry.attr;
        attr.st_size = size as i64;
        attr.st_gid = 49;
        COPY_BUDGET.with(|b| b.set(Some(size.min(data.len()) as u64)));
        let result = ov.setattr(
            entry.inode,
            attr,
            None,
            SetattrValid::SIZE | SetattrValid::GID,
        );
        COPY_BUDGET.with(|b| assert_eq!(b.replace(None), Some(0)));
        let st = result.unwrap().0;
        assert_eq!((st.st_mode & 0o7777, st.st_gid), (0o400, 49));
        let mut expected = data.to_vec();
        expected.resize(size, 0);
        assert_eq!(
            std::fs::read(vol.join("rootfs-upper/etc/hosts")).unwrap(),
            expected
        );
        assert_eq!(std::fs::read(vol.join("rootfs/etc/hosts")).unwrap(), data);
        std::fs::remove_dir_all(vol).unwrap();
    }
}
