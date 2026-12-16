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
    // copy_up_dir_from records the virtual lower mode instead of exposing the
    // host group/setgid mode.
    let lower_doc_mode = std::fs::metadata(vol.join("rootfs/usr/share/doc"))
        .unwrap()
        .mode() as u32
        & 0o7777;
    ov.copy_up_dir(b"usr/share/doc").unwrap();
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
    let mut data = encode_meta_header(0, 0, &[]).to_vec();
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

    fs.revoke_agent_state();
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
    let mut body = encode_meta_header(0, 0, &[]).to_vec();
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
        let mut bad = encode_meta_header(0, 0, &[]).to_vec();
        bad.extend_from_slice(&encode_meta_frame(&payload));
        std::fs::write(&meta, &bad).unwrap();
        let err = match Overlay::from_volume_dir(&vol) {
            Ok(_) => panic!("malformed metadata payload must fail activation"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    // Oversized headers/counts and files are refused by the bounded read.
    let huge_header = encode_meta_header(MAX_SNAPSHOT_BYTES + 1, 0, &[]);
    std::fs::write(&meta, &huge_header).unwrap();
    assert_eq!(
        Overlay::from_volume_dir(&vol)
            .err()
            .expect("oversized snapshot must fail activation")
            .kind(),
        std::io::ErrorKind::InvalidData
    );
    let too_many = encode_meta_header(0, MAX_META_ENTRIES as u32 + 1, &[]);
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
        let mut buf = encode_meta_header(0, 0, &[]).to_vec();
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
        let mut buf = encode_meta_header(0, 0, &[]).to_vec();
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
    super::copy_fd_fallback(&src, &dst_file).unwrap();
    assert_eq!(std::fs::read(&dst_path).unwrap(), payload);
    // Calling again at EOF is a harmless no-op.
    super::copy_fd_fallback(&src, &dst_file).unwrap();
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
fn legacy_snapshot_and_wal_upgrade_only_on_the_first_change() {
    let (vol, _) = fixture();
    let path = vol.join("rootfs-upper/.sandswap-meta");
    let mut body = Vec::new();
    encode_snapshot_entry(
        &mut body,
        b"etc/hosts",
        &Override {
            mode: Some(0o600),
            ..Default::default()
        },
    );
    let mut bytes = encode_meta_header(body.len() as u64, 1, &body).to_vec();
    bytes.extend(body);
    bytes.extend(encode_meta_frame(&wal_xattr_set(
        b"etc/hosts",
        b"user.x",
        b"old",
    )));
    std::fs::write(&path, &bytes).unwrap();
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    ov.record_override(b"etc/hosts", |o| o.uid = Some(42))
        .unwrap();
    assert!(std::fs::read(&path)
        .unwrap()
        .starts_with(metadata::INDEX_MAGIC));
    drop(ov);
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    let entry = ov.overrides.get(b"etc/hosts").unwrap().unwrap();
    assert_eq!((entry.mode, entry.uid), (Some(0o600), Some(42)));
    assert_eq!(entry.xattrs[b"user.x".as_slice()], b"old");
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
        .record_override(b"etc/hosts", |o| o.mode = Some(0o777))
        .is_err());
    assert!(ov.compact_meta().is_err());
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    std::fs::remove_dir_all(vol).unwrap();
}

#[test]
fn legacy_xattrs_do_not_count_again_on_each_chmod() {
    let (vol, _) = fixture();
    let path = vol.join("rootfs-upper/.sandswap-meta");
    let mut ov = Override::default();
    ov.xattrs.insert(b"user.large".to_vec(), vec![0; MAX_XATTR_VALUE]);
    let mut body = Vec::new();
    encode_snapshot_entry(&mut body, b"etc/hosts", &ov);
    let mut bytes = encode_meta_header(body.len() as u64, 1, &body).to_vec();
    bytes.extend(body);
    ov.mode = Some(0o640);
    let frame = encode_meta_frame(&wal_meta(b"etc/hosts", &ov));
    for _ in 0..4096 {
        bytes.extend_from_slice(&frame);
    }
    std::fs::write(&path, bytes).unwrap();
    let loaded = Overlay::from_volume_dir(&vol).unwrap();
    let current = loaded.overrides.get(b"etc/hosts").unwrap().unwrap();
    assert_eq!(current.mode, ov.mode);
    assert_eq!(current.xattrs, ov.xattrs);
    std::fs::remove_dir_all(vol).unwrap();
}
