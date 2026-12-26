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

fn ov_get(ov: &Overlay, rel: &[u8]) -> Option<Override> {
    ov.meta.get_override(rel).unwrap()
}

fn ov_has(ov: &Overlay, rel: &[u8]) -> bool {
    ov_get(ov, rel).is_some()
}

fn ov_mode(ov: &Overlay, rel: &[u8]) -> Option<u32> {
    ov.meta.get_meta(rel).unwrap().and_then(|o| o.mode)
}

fn ov_len(ov: &Overlay) -> usize {
    ov.meta.visible_count().unwrap()
}

fn file_of(ov: &Overlay, h: u64) -> &File {
    match ov.handles.get(&h).unwrap() {
        OHandle::File { file, .. } => file,
        _ => panic!("not a file handle"),
    }
}

thread_local! {
    static COPY_BUDGET: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
    static DIR_ERROR: std::cell::Cell<Option<i32>> = const { std::cell::Cell::new(None) };
}

pub(super) fn fail_dir_op_if_requested() -> io::Result<()> {
    match DIR_ERROR.take() {
        Some(errno) => Err(io::Error::from_raw_os_error(errno)),
        None => Ok(()),
    }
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
    ov.create(
        etc.inode,
        b"newfile",
        0o644,
        libc::O_WRONLY as u32,
        0,
        0,
        0,
    )
    .unwrap();
    assert_eq!(ov_mode(&ov, b"etc"), Some(0o700));
    // copy_up_dir_from records the virtual lower mode instead of exposing the
    // host group/setgid mode.
    let lower_doc_mode = std::fs::metadata(vol.join("rootfs/usr/share/doc"))
        .unwrap()
        .mode() as u32
        & 0o7777;
    ov.ensure_upper_for_rel(b"usr/share/doc").unwrap();
    assert_eq!(ov_mode(&ov, b"usr/share/doc"), Some(lower_doc_mode));
    // Renaming a lower-only directory must not overwrite its moved mode
    // override with the lower template mode.
    ov.record_override(b"usr/share/doc", |o| o.mode = Some(0o700))
        .unwrap();
    let usr = root_lookup(&mut ov, b"usr").unwrap();
    let share = lookup(&mut ov, usr.inode, b"share").unwrap();
    ov.rename(share.inode, b"doc", share.inode, b"doc2", 0)
        .unwrap();
    assert!(!ov_has(&ov, b"usr/share/doc"));
    assert_eq!(ov_mode(&ov, b"usr/share/doc2"), Some(0o700));
    drop(ov);
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(ov_mode(&ov, b"usr/share/doc2"), Some(0o700));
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
    let (vol, mut ov) = fixture();
    let bad = Override {
        redirect: Some(b"../escape".to_vec()),
        ..Default::default()
    };
    assert_eq!(
        ov.meta
            .put_override(b"etc", &bad)
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EINVAL)
    );
    assert!(ov.meta.get_override(b"etc").unwrap().is_none());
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
    assert!(root_lookup(&mut ov, META_PENDING_NAME).is_err());
    assert!(root_lookup(&mut ov, b".wh.hosts").is_err());
    assert!(root_lookup(&mut ov, b".sandswap-template").is_err());
    assert!(root_lookup(&mut ov, b".stamp.tmp-1").is_err());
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
    fs.volume_root_ino.store(12345, Ordering::Release);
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
        b".sandswap-tmp-meta-pending\0",
        b".wh.hosts\0",
        b".stamp.tmp-1\0",
        b".template.tmp-1\0",
        b".provisioning\0",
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
        b".template.tmp-1\0",
        b".provisioning\0",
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
fn metadata_roundtrip_and_delete_recreate() {
    let (vol, mut ov) = fixture();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    ov.record_override(b"etc/hosts", |o| {
        o.uid = Some(7);
        o.mode = Some(0o640);
    });
    ov.record_xattr_set(b"etc/hosts", b"user.k", b"v").unwrap();
    ov.sync_meta();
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
    // Unlink records the exact deletion without growing the tombstone set;
    // recreate starts clean.
    ov.unlink(etc.inode, b"hosts").unwrap();
    assert!(ov.meta.get_override(b"etc/hosts").unwrap().is_none());
    ov.sync_meta();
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
    ov.sync_meta();
    drop(ov);

    // The recreate-after-delete record survives a reload without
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
fn prefix_delete_removes_prior_entries_but_keeps_later_ones() {
    let (vol, mut ov) = fixture();
    ov.record_override(b"etc/dir/old", |o| o.mode = Some(0o600))
        .unwrap();
    ov.meta.remove_tree(b"etc/dir").unwrap();
    ov.record_override(b"etc/dir/new", |o| o.mode = Some(0o640))
        .unwrap();
    drop(ov);
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    assert!(!ov_has(&ov, b"etc/dir/old"));
    assert_eq!(ov_mode(&ov, b"etc/dir/new"), Some(0o640));
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn rename_directory_moves_metadata_without_growing_the_live_table() {
    let (vol, mut ov) = fixture();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let dir = ov.mkdir(etc.inode, b"d", 0o755, 0, 0, 0).unwrap();
    for i in 0..32u32 {
        let name = format!("f{i}");
        ov.create(
            dir.inode,
            name.as_bytes(),
            0o600,
            libc::O_WRONLY as u32,
            0,
            0,
            0,
        )
        .unwrap();
    }
    // Renaming a directory into its own subtree is refused before any
    // metadata can be split across old and new prefixes.
    assert_eq!(
        ov.rename(etc.inode, b"d", dir.inode, b"inside", 0)
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EINVAL)
    );
    let before = ov.meta.live_record_count();
    ov.rename(etc.inode, b"d", etc.inode, b"d2", 0).unwrap();
    assert_eq!(ov.meta.live_record_count(), before);
    assert!(ov.meta.get_override(b"etc/d").unwrap().is_none());
    assert!(ov.meta.get_override(b"etc/d2/f31").unwrap().is_some());
    drop(ov);
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    assert!(!ov_has(&ov, b"etc/d"));
    assert_eq!(ov_mode(&ov, b"etc/d2"), Some(0o755));
    assert_eq!(ov_mode(&ov, b"etc/d2/f31"), Some(0o600));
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
    assert_eq!(ov_mode(&ov, b"usr/bin/tool"), Some(0o600));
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
    // Force compaction to run before the next record append while
    // move_inode_path publishes the move.
    ov.compact_meta().unwrap();
    ov.rename(bin.inode, b"moveme", bin.inode, b"moved", 0)
        .unwrap();
    drop(ov);
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    assert!(!ov_has(&ov, b"usr/bin/moveme"));
    assert_eq!(ov_mode(&ov, b"usr/bin/moved"), Some(0o600));
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn metadata_compaction_bounds_the_log() {
    let (vol, mut ov) = fixture();
    for i in 0..500 {
        let p = format!("etc/file-{i}");
        ov.record_override(p.as_bytes(), |o| o.mode = Some(0o600));
    }
    ov.sync_meta();
    ov.compact_meta().unwrap();
    let data = std::fs::read(vol.join("rootfs-upper/.sandswap-meta")).unwrap();
    assert!(!data.is_empty());
    assert!(data.len() < 512 * 1024, "compacted metadata is {} bytes", data.len());
    drop(ov);
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(ov.meta.live_record_count(), 500);
    assert_eq!(ov_mode(&ov, b"etc/file-499"), Some(0o600));
    let _ = std::fs::remove_dir_all(vol);
}
#[test]
fn metadata_parser_survives_hostile_and_truncated_input() {
    let (vol, mut ov) = fixture();
    ov.record_override(b"etc/hosts", |o| o.mode = Some(0o600))
        .unwrap();
    ov.record_xattr_set(b"etc/hosts", b"user.k", b"v").unwrap();
    ov.sync_meta();
    drop(ov);
    let meta = vol.join("rootfs-upper/.sandswap-meta");
    let good = std::fs::read(&meta).unwrap();
    for cut in [0usize, 17, 64, 4096, 4160, good.len().min(8192)] {
        if cut > good.len() {
            continue;
        }
        std::fs::write(&meta, &good[..cut]).unwrap();
        if let Ok(ov) = Overlay::from_volume_dir(&vol) {
            let _ = ov.meta.get_override(b"etc/hosts");
            let _ = ov.meta.visible_count();
        }
    }
    let mut state: u64 = 0x1234_5678_9abc_def0;
    for round in 0..64usize {
        let len = (round * 97 + 13) % 8192;
        let mut buf = vec![0u8; len];
        for b in buf.iter_mut() {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (state >> 33) as u8;
        }
        std::fs::write(&meta, &buf).unwrap();
        if let Ok(ov) = Overlay::from_volume_dir(&vol) {
            let _ = ov.meta.get_override(b"etc/hosts");
            let _ = ov.meta.visible_count();
        }
    }
    std::fs::write(&meta, &good).unwrap();
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(ov_mode(&ov, b"etc/hosts"), Some(0o600));
    let _ = std::fs::remove_dir_all(vol);
}
#[test]
fn published_file_never_reopens_with_host_permissions_after_failed_commit() {
    for stage in 1..=4 {
        let (vol, mut ov) = fixture();
        ov.record_override(b"etc/hosts", |o| o.mode = Some(0o640))
            .unwrap();
        ov.sync_meta().unwrap();
        let prepared = prepared_for_test(&vol);
        ov.meta.set_fail_commit_stage_for_test(stage);
        ov.create(
            ov.root_id,
            b"private",
            0o600,
            libc::O_RDWR as u32,
            0,
            1234,
            1234,
        )
        .unwrap();
        assert!(vol.join("rootfs-upper/private").exists());
        assert!(ov.sync_meta().is_err());
        assert!(ov.finish_meta().is_err());
        drop(ov);
        assert!(Overlay::from_volume_dir(&vol).is_err(), "stage {}", stage);
        assert!(test_router(&vol).install_overlay(prepared, &vol).is_err());
        std::fs::remove_dir_all(vol).unwrap();
    }
}

#[test]
fn existing_guard_refuses_publication_before_host_create() {
    let (vol, mut ov) = fixture();
    let upper = vol.join("rootfs-upper");
    let marker = upper.join(".sandswap-tmp-meta-pending");
    std::fs::write(&marker, b"prior").unwrap();
    let usage = ov.meta.usage_for_test();
    expect_errno(
        ov.create(ov.root_id, b"private", 0o600, libc::O_RDWR as u32, 0, 1, 2),
        libc::EEXIST,
    );
    assert_eq!(ov.meta.usage_for_test(), usage);
    assert!(!upper.join("private").exists());
    expect_errno(ov.finish_meta(), libc::EEXIST);
    drop(ov);
    assert_eq!(std::fs::read(marker).unwrap(), b"prior");
    assert!(Overlay::from_volume_dir(&vol).is_err());
    std::fs::remove_dir_all(vol).unwrap();
}

#[test]
fn missing_meta_inode_refuses_guard_before_host_create() {
    let (vol, mut ov) = fixture();
    let upper = vol.join("rootfs-upper");
    std::fs::rename(upper.join(".sandswap-meta"), upper.join("saved")).unwrap();
    let usage = ov.meta.usage_for_test();
    expect_errno(
        ov.create(ov.root_id, b"private", 0o600, libc::O_RDWR as u32, 0, 1, 2),
        libc::ENOENT,
    );
    assert_eq!(ov.meta.usage_for_test(), usage);
    assert!(!upper.join("private").exists());
    std::fs::rename(upper.join("saved"), upper.join(".sandswap-meta")).unwrap();
    expect_errno(ov.finish_meta(), libc::ENOENT);
    drop(ov);
    std::fs::remove_dir_all(vol).unwrap();
}

fn assert_guard_blocks_reuse(vol: PathBuf, mut ov: Overlay, errno: i32) {
    let marker = vol.join("rootfs-upper/.sandswap-tmp-meta-pending");
    assert!(marker.exists());
    expect_errno(ov.sync_meta(), errno);
    expect_errno(ov.finish_meta(), errno);
    let fs = test_router(&vol);
    fs.state.lock().unwrap().overlay = Some(ov);
    expect_errno(fs.revoke_agent_state(), errno);
    assert!(marker.exists());
    assert!(Overlay::from_volume_dir(&vol).is_err());
    std::fs::remove_dir_all(vol).unwrap();
}

#[test]
fn uncertain_publication_keeps_guard_across_transport_errors() {
    for err in [
        io::Error::from_raw_os_error(libc::ESTALE),
        io::Error::from_raw_os_error(libc::ETIMEDOUT),
        io::Error::from_raw_os_error(libc::EINTR),
        io::Error::from_raw_os_error(libc::ENOTCONN),
        io::Error::from_raw_os_error(libc::ECONNRESET),
        io::Error::other("lost reply"),
    ] {
        let (vol, mut ov) = fixture();
        let raw = err.raw_os_error();
        let result = ov.with_meta(
            |meta| meta.update_meta_fields(b"private", |m| m.mode = Some(0o600)),
            |dir| {
                mkdir_at(dir, b"private", 0o770)?;
                Err::<(), _>(err)
            },
        );
        assert_eq!(result.unwrap_err().raw_os_error(), raw);
        assert_guard_blocks_reuse(vol, ov, raw.unwrap_or(libc::EIO));
    }
}

#[test]
fn host_only_failure_creates_guard_even_if_link_fails() {
    for missing in [false, true] {
        let (vol, mut ov) = fixture();
        let upper = vol.join("rootfs-upper");
        assert!(!ov.meta.has_pending_work());
        let result = ov.with_meta(
            |_| Ok(()),
            |dir| {
                assert!(!upper.join(".sandswap-tmp-meta-pending").exists());
                mkdir_at(dir, b"partial", 0o770)?;
                if missing {
                    std::fs::rename(upper.join(".sandswap-meta"), upper.join("saved"))?;
                }
                Err::<(), _>(io::Error::from_raw_os_error(libc::EIO))
            },
        );
        expect_errno(result, libc::EIO);
        assert!(upper.join("partial").is_dir());
        assert_guard_blocks_reuse(vol, ov, libc::EIO);
    }
}

#[test]
fn guard_after_interrupted_parent_creation_and_partial_rmdir() {
    let (vol, mut ov) = fixture();
    DIR_ERROR.set(Some(libc::EINTR));
    expect_errno(ensure_upper_dir(&mut ov, b"etc"), libc::EINTR);
    assert!(vol.join("rootfs-upper/etc").is_dir());
    assert_guard_blocks_reuse(vol, ov, libc::EINTR);

    let (vol, mut ov) = fixture();
    let dir = vol.join("rootfs-upper/empty");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join(".wh.file"), b"").unwrap();
    DIR_ERROR.set(Some(libc::EACCES));
    expect_errno(ov.rmdir(ov.root_id, b"empty"), libc::EIO);
    assert!(dir.is_dir() && !dir.join(".wh.file").exists());
    assert_guard_blocks_reuse(vol, ov, libc::EIO);
}

#[test]
fn failed_whiteout_rollback_keeps_guard() {
    let (vol, mut ov) = fixture();
    let wh = vol.join("rootfs-upper/.wh.hidden");
    let result = ov.with_meta(
        |_| Ok(()),
        |dir| {
            with_whiteout(dir, b"", b"hidden", true, || {
                std::fs::remove_file(&wh)?;
                std::fs::create_dir(&wh)?;
                Err(einval())
            })
        },
    );
    expect_errno(result, libc::EIO);
    assert!(wh.is_dir());
    assert_guard_blocks_reuse(vol, ov, libc::EIO);
}

#[test]
fn failed_host_rollback_blocks_sync_revoke_and_reopen() {
    let (vol, mut ov) = fixture();
    let upper = vol.join("rootfs-upper");
    let usage = ov.meta.usage_for_test();
    // Force whiteout removal to fail, then make unlinkat of the new entry
    // fail too by publishing a directory in place of the expected file.
    std::fs::create_dir(upper.join(".wh.private")).unwrap();
    expect_errno(
        ov.publish_entry(
            b"private",
            |meta| meta.update_meta_fields(b"private", |m| m.mode = Some(0o600)),
            false,
            |dir| mkdir_at(dir, b"private", 0o770),
        ),
        libc::EIO,
    );
    assert!(upper.join("private").is_dir());
    assert_eq!(ov.meta.usage_for_test(), usage);
    expect_errno(root_lookup(&mut ov, b"private"), libc::EIO);
    assert_guard_blocks_reuse(vol, ov, libc::EIO);
}

#[test]
fn guard_removal_and_compaction_errors_survive_revoke() {
    for compact in [false, true] {
        let (vol, mut ov) = fixture();
        let marker = vol.join("rootfs-upper/.sandswap-tmp-meta-pending");
        let (e, h, _) = ov
            .create(ov.root_id, b"private", 0o600, libc::O_RDWR as u32, 0, 1, 2)
            .unwrap();
        assert!(marker.exists());
        let errno = if compact {
            ov.meta.break_directory_sync_for_test();
            expect_errno(ov.compact_meta(), libc::EBADF);
            libc::EBADF
        } else {
            std::fs::remove_file(&marker).unwrap();
            std::fs::create_dir(&marker).unwrap();
            libc::EISDIR
        };
        expect_errno(ov.sync_meta(), errno);
        expect_errno(ov.finish_meta(), errno);
        let fs = test_router(&vol);
        fs.state.lock().unwrap().overlay = Some(ov);
        let ctx = Context {
            uid: 0,
            gid: 0,
            pid: 0,
        };
        expect_errno(fs.fsync(ctx, e.inode, false, OVL_BIT | h.unwrap()), errno);
        expect_errno(fs.revoke_agent_state(), errno);
        assert!(marker.exists());
        assert!(Overlay::from_volume_dir(&vol).is_err());
        std::fs::remove_dir_all(vol).unwrap();
    }
}

#[test]
fn guard_is_private_until_compaction_completes() {
    let (vol, mut ov) = fixture();
    let root = ov.root_id;
    let marker = vol.join("rootfs-upper/.sandswap-tmp-meta-pending");
    ov.create(root, b"private", 0o600, libc::O_RDWR as u32, 0, 1, 2)
        .unwrap();
    let dh = ov.opendir(root).unwrap();
    let entries = ov.readdir(dh, 0).unwrap();
    assert!(!entries
        .entries
        .iter()
        .any(|e| e.name.to_bytes() == META_PENDING_NAME));
    expect_errno(ov.unlink(root, META_PENDING_NAME), libc::EPERM);
    expect_errno(
        ov.rename(root, b"private", root, META_PENDING_NAME, 0),
        libc::ENOENT,
    );
    expect_errno(
        ov.create(root, META_PENDING_NAME, 0o600, libc::O_RDWR as u32, 0, 1, 2),
        libc::ENOENT,
    );
    let meta = vol.join("rootfs-upper/.sandswap-meta");
    let pending = std::fs::metadata(&meta).unwrap();
    assert_eq!(pending.ino(), std::fs::metadata(&marker).unwrap().ino());
    assert_eq!(pending.nlink(), 2);
    ov.compact_meta().unwrap();
    assert!(!marker.exists());
    assert_eq!(std::fs::metadata(meta).unwrap().nlink(), 1);
    drop(ov);
    let mut fresh = Overlay::from_volume_dir(&vol).unwrap();
    let st = root_lookup(&mut fresh, b"private").unwrap().attr;
    assert_eq!((st.st_mode & 0o7777, st.st_uid, st.st_gid), (0o600, 1, 2));
    drop(fresh);
    std::fs::remove_dir_all(vol).unwrap();
}

#[test]
fn virtual_chmod_chown_sync_without_publication_guard() {
    let (vol, mut ov) = fixture();
    let marker = vol.join("rootfs-upper/.sandswap-tmp-meta-pending");
    let valid = SetattrValid::MODE | SetattrValid::UID | SetattrValid::GID;
    let (entry, _, _) = ov
        .create(ov.root_id, b"file", 0o644, libc::O_RDWR as u32, 0, 0, 0)
        .unwrap();
    ov.sync_meta().unwrap();
    let mut attr = entry.attr;
    attr.st_mode = 0o600;
    attr.st_uid = 1;
    attr.st_gid = 2;
    ov.setattr(entry.inode, attr, None, valid).unwrap();
    assert!(!marker.exists());
    ov.sync_meta().unwrap();
    drop(ov);

    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    let entry = root_lookup(&mut ov, b"file").unwrap();
    let mut st = entry.attr;
    assert_eq!((st.st_mode & 0o7777, st.st_uid, st.st_gid), (0o600, 1, 2));
    st.st_mode = 0o400;
    for stage in [3, 4] {
        let entry = root_lookup(&mut ov, b"file").unwrap();
        ov.meta.set_fail_commit_stage_for_test(stage);
        ov.setattr(entry.inode, st, None, SetattrValid::MODE).unwrap();
        assert!(!marker.exists());
        assert!(ov.sync_meta().is_err());
        ov.meta.set_fail_commit_stage_for_test(0);
        expect_errno(ov.finish_meta(), libc::EIO);
        drop(ov);
        assert!(!marker.exists());
        ov = Overlay::from_volume_dir(&vol).unwrap();
        let reopened = root_lookup(&mut ov, b"file").unwrap().attr;
        // Stage 3 fails before the header write. Stage 4 leaves a complete
        // new header in the page cache, even though fdatasync never ran.
        let mode = if stage == 3 { 0o600 } else { 0o400 };
        assert_eq!(
            (reopened.st_mode & 0o7777, reopened.st_uid, reopened.st_gid),
            (mode, 1, 2)
        );
    }
    drop(ov);
    std::fs::remove_dir_all(vol).unwrap();
}

#[test]
fn earlier_sync_and_failed_edit_cannot_clear_a_later_publication() {
    let (vol, mut ov) = fixture();
    let prepared = prepared_for_test(&vol);
    let (entry, _, _) = ov
        .create(
            ov.root_id,
            b"private",
            0o644,
            libc::O_RDWR as u32,
            0,
            1234,
            1234,
        )
        .unwrap();
    let marker = vol.join("rootfs-upper/.sandswap-tmp-meta-pending");
    assert!(marker.exists());
    assert!(root_lookup(&mut ov, META_PENDING_NAME).is_err());
    assert!(test_router(&vol).install_overlay(prepared, &vol).is_err());
    let target = ov.meta.sync_target();
    let cow::CowSyncStep::Wait { completion, seq } = ov.meta.prepare_sync(target).unwrap() else {
        panic!("expected pending metadata commit");
    };
    completion.wait_seq(seq);
    let mut attr = entry.attr;
    attr.st_mode = 0o600;
    ov.setattr(entry.inode, attr, None, SetattrValid::MODE)
        .unwrap();
    assert!(matches!(
        ov.meta.prepare_sync(target).unwrap(),
        cow::CowSyncStep::Done
    ));
    expect_errno(
        ov.with_meta(
            |meta| meta.update_meta_fields(b"private", |m| m.uid = Some(77)),
            |_| Err::<(), _>(einval()),
        ),
        libc::EINVAL,
    );
    assert!(marker.exists());
    assert!(Overlay::from_volume_dir(&vol).is_err());
    ov.finish_meta().unwrap();
    assert!(!marker.exists());
    drop(ov);
    let mut fresh = Overlay::from_volume_dir(&vol).unwrap();
    let st = root_lookup(&mut fresh, b"private").unwrap().attr;
    assert_eq!(
        (st.st_mode & 0o7777, st.st_uid, st.st_gid),
        (0o600, 1234, 1234)
    );
    drop(fresh);
    std::fs::remove_dir_all(vol).unwrap();
}

#[test]
fn metadata_headers_fail_closed_and_records_validate_lazily() {
    let (vol, mut ov) = fixture();
    ov.record_override(b"etc/hosts", |o| o.uid = Some(7))
        .unwrap();
    ov.record_override(b"etc/hosts2", |o| o.mode = Some(0o600))
        .unwrap();
    ov.sync_meta().unwrap();
    ov.compact_meta().unwrap();
    drop(ov);
    let meta = vol.join("rootfs-upper/.sandswap-meta");
    let data = std::fs::read(&meta).unwrap();
    assert!(data.len() > 4160);
    let mut one = data.clone();
    one[0] ^= 0xff;
    std::fs::write(&meta, &one).unwrap();
    assert!(Overlay::from_volume_dir(&vol).is_err());
    let mut both = data.clone();
    both[0] ^= 0xff;
    both[4096] ^= 0xff;
    std::fs::write(&meta, &both).unwrap();
    let err = match Overlay::from_volume_dir(&vol) {
        Ok(_) => panic!("corrupt metadata headers must fail activation"),
        Err(e) => e,
    };
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    std::fs::write(&meta, &data).unwrap();
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    ov.meta.corrupt_root_page_for_test().unwrap();
    drop(ov);
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(
        ov.meta.get_override(b"etc/hosts").unwrap_err().kind(),
        std::io::ErrorKind::InvalidData
    );
    let _ = std::fs::remove_dir_all(vol);
}
#[test]
fn recreate_allocates_a_fresh_nodeid_and_keeps_the_open_snapshot() {
    let (vol, mut ov) = fixture();
    let usr = root_lookup(&mut ov, b"usr").unwrap();
    let bin = lookup(&mut ov, usr.inode, b"bin").unwrap();
    let tool = lookup(&mut ov, bin.inode, b"tool").unwrap();
    let old_id = tool.inode;
    let (h, _) = ov
        .open_file(old_id, libc::O_RDONLY as u32)
        .unwrap();
    let h = h.unwrap();
    ov.record_override(b"usr/bin/tool", |o| o.mode = Some(0o600));

    ov.unlink(bin.inode, b"tool").unwrap();
    let (new_entry, _h2, _) = ov
        .create(
            bin.inode,
            b"tool",
            0o644,
            libc::O_WRONLY as u32,
            0,
            0,
            0,
        )
        .unwrap();
    assert_ne!(new_entry.inode, old_id, "recreated path must get a fresh nodeid");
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
        });
        if i % 1000 == 0 {
            ov.record_xattr_set(p.as_bytes(), b"user.x", b"v").unwrap();
        }
    }
    // Churn one path past the runtime compaction threshold; the log must
    // stay bounded even though every chmod appends a record.
    for _ in 0..80_000 {
        ov.record_override(b"etc/churn", |o| o.mode = Some(0o644));
    }
    let len = std::fs::metadata(vol.join("rootfs-upper/.sandswap-meta"))
        .unwrap()
        .len();
    assert!(
        len <= 64 << 20,
        "metadata file grew to {len} bytes despite compaction"
    );
    ov.compact_meta().unwrap();
    drop(ov);
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(ov.meta.live_record_count(), 10_001);
    let o = ov_get(&ov, b"etc/s9999").unwrap();
    assert_eq!(o.uid, Some(42));
    assert_eq!(o.mode, Some(0o600));
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn wire_name_and_meta_fuzz_never_panics() {
    // The wire's only name door and the untrusted metadata file are fed
    // deterministic pseudo-random bytes: neither may panic, and the loader
    // must stay within its caps.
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
    for round in 0..64u32 {
        let len = (round as usize * 31 + 1) % 65536;
        let mut buf = vec![0u8; len];
        for b in buf.iter_mut() {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (state >> 33) as u8;
        }
        std::fs::write(&meta, &buf).unwrap();
        if let Ok(ov) = Overlay::from_volume_dir(&vol) {
            let _ = ov.meta.get_override(b"etc/hosts");
            let _ = ov.meta.visible_count();
        }
    }
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn empty_metadata_activation_is_lazy_and_initializes_on_first_write() {
    let (vol, ov) = fixture();
    let meta = vol.join("rootfs-upper/.sandswap-meta");
    assert_eq!(std::fs::metadata(&meta).unwrap().len(), 0);
    drop(ov);
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(std::fs::metadata(&meta).unwrap().len(), 0);
    drop(ov);
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    ov.record_override(b"etc/hosts", |o| o.mode = Some(0o600))
        .unwrap();
    ov.sync_meta();
    assert!(std::fs::metadata(&meta).unwrap().len() > 0);
    assert_eq!(ov.meta.live_record_count(), 1);
    ov.compact_meta().unwrap();
    drop(ov);
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(ov.meta.live_record_count(), 1);
    assert_eq!(ov_mode(&ov, b"etc/hosts"), Some(0o600));
    let _ = std::fs::remove_dir_all(vol);
}
#[test]
fn missing_metadata_removals_leave_the_store_clean() {
    let (vol, mut ov) = fixture();
    let meta = vol.join("rootfs-upper/.sandswap-meta");
    assert_eq!(std::fs::metadata(&meta).unwrap().len(), 0);
    ov.meta.remove_exact(b"etc/missing").unwrap();
    ov.meta.remove_tree(b"etc/missing").unwrap();
    assert!(!ov.meta.has_pending_work());
    drop(ov);
    assert_eq!(std::fs::metadata(&meta).unwrap().len(), 0);
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    assert!(!ov_has(&ov, b"etc/missing"));
    drop(ov);
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    ov.record_override(b"etc/new", |o| o.mode = Some(0o600))
        .unwrap();
    ov.sync_meta();
    drop(ov);
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(ov_mode(&ov, b"etc/new"), Some(0o600));
    drop(ov);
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
    ov.record_override(b"etc/hosts", |o| o.uid = Some(7))
        .unwrap();
    ov.fsyncdir(etc.inode, false).unwrap();
    ov.sync_meta();
    assert_eq!(
        ov.fsyncdir(hosts.inode, false).unwrap_err().raw_os_error(),
        Some(libc::ENOTDIR)
    );
    drop(ov);
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let f = lookup(&mut ov, etc.inode, b"f").unwrap();
    assert_eq!(f.attr.st_mode & 0o7777, 0o644);
    let hosts = lookup(&mut ov, etc.inode, b"hosts").unwrap();
    assert_eq!(hosts.attr.st_uid, 7);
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
fn metadata_format_version_is_explicit_and_unknown_versions_fail_closed() {
    let (vol, mut ov) = fixture();
    ov.record_override(b"etc/hosts", |o| o.mode = Some(0o600))
        .unwrap();
    ov.sync_meta();
    ov.compact_meta().unwrap();
    drop(ov);
    let meta = vol.join("rootfs-upper/.sandswap-meta");
    let data = std::fs::read(&meta).unwrap();
    assert_eq!(&data[..8], &cow::COW_MAGIC[..]);
    let stored = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
    assert_eq!(stored, cow::COW_FORMAT_VERSION);
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(ov_mode(&ov, b"etc/hosts"), Some(0o600));
    drop(ov);
    let mut future = data.clone();
    future[8] = future[8].wrapping_add(1);
    future[4096 + 8] = future[4096 + 8].wrapping_add(1);
    std::fs::write(&meta, &future).unwrap();
    let err = Overlay::from_volume_dir(&vol)
        .err()
        .expect("unknown format version must fail activation");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    let _ = std::fs::remove_dir_all(vol);
}
#[test]
fn compaction_temp_residue_is_ignored_and_replaced() {
    let (vol, mut ov) = fixture();
    ov.record_override(b"etc/hosts", |o| o.mode = Some(0o600))
        .unwrap();
    ov.compact_meta().unwrap();
    drop(ov);
    let tmp = vol.join("rootfs-upper/.sandswap-meta.tmp");
    std::fs::write(&tmp, b"stale partial compaction data").unwrap();
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(ov_mode(&ov, b"etc/hosts"), Some(0o600));
    ov.record_override(b"etc/new", |o| o.mode = Some(0o640))
        .unwrap();
    ov.compact_meta().unwrap();
    assert!(!tmp.exists(), "compaction must rename/replace the temp file");
    drop(ov);
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(ov_mode(&ov, b"etc/hosts"), Some(0o600));
    assert_eq!(ov_mode(&ov, b"etc/new"), Some(0o640));
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn xattr_posix_flags_and_size_queries() {
    let (vol, mut ov) = fixture();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let hosts = lookup(&mut ov, etc.inode, b"hosts").unwrap();
    ov.xattr_set(hosts.inode, b"user.k", b"value", 0).unwrap();
    assert_eq!(
        ov.xattr_set(hosts.inode, b"user.k", b"v", 1)
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EEXIST)
    );
    assert_eq!(
        ov.xattr_set(hosts.inode, b"user.missing", b"v", 2)
            .unwrap_err()
            .raw_os_error(),
        Some(libc::ENODATA)
    );
    assert_eq!(
        ov.xattr_set(hosts.inode, b"user.k", b"v", 4)
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EINVAL)
    );
    match ov.xattr_get(hosts.inode, b"user.k", 0).unwrap() {
        GetxattrReply::Count(n) => assert_eq!(n, 5),
        other => panic!("expected count, got {other:?}"),
    }
    assert_eq!(
        ov.xattr_get(hosts.inode, b"user.k", 2)
            .unwrap_err()
            .raw_os_error(),
        Some(libc::ERANGE)
    );
    match ov.xattr_get(hosts.inode, b"user.k", 5).unwrap() {
        GetxattrReply::Value(v) => assert_eq!(v, b"value"),
        other => panic!("expected value, got {other:?}"),
    }
    let list_len = match ov.xattr_list(hosts.inode, 0).unwrap() {
        ListxattrReply::Count(n) => n,
        other => panic!("expected count, got {other:?}"),
    };
    assert!(list_len >= 7);
    assert_eq!(
        ov.xattr_list(hosts.inode, list_len - 1)
            .unwrap_err()
            .raw_os_error(),
        Some(libc::ERANGE)
    );
    match ov.xattr_list(hosts.inode, list_len).unwrap() {
        ListxattrReply::Names(v) => {
            let joined = String::from_utf8_lossy(&v);
            assert!(joined.split('\0').any(|n| n == "user.k"), "{joined:?}");
        }
        other => panic!("expected names, got {other:?}"),
    }
    ov.xattr_set(hosts.inode, b"user.k", b"v2", 2).unwrap();
    match ov.xattr_get(hosts.inode, b"user.k", 2).unwrap() {
        GetxattrReply::Value(v) => assert_eq!(v, b"v2"),
        other => panic!("expected value, got {other:?}"),
    }
    ov.xattr_remove(hosts.inode, b"user.k").unwrap();
    assert_eq!(
        ov.xattr_remove(hosts.inode, b"user.k")
            .unwrap_err()
            .raw_os_error(),
        Some(libc::ENODATA)
    );
    let bin = root_lookup(&mut ov, b"bin").unwrap();
    for e in [
        ov.xattr_get(bin.inode, b"user.k", 0).unwrap_err(),
        ov.xattr_list(bin.inode, 0).unwrap_err(),
        ov.xattr_set(bin.inode, b"user.k", b"v", 0).unwrap_err(),
        ov.xattr_remove(bin.inode, b"user.k").unwrap_err(),
    ] {
        assert_eq!(e.raw_os_error(), Some(libc::EOPNOTSUPP));
    }
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn hardlink_copies_metadata_and_rename_over_replaces_destination() {
    let (vol, mut ov) = fixture();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let (a, _h, _) = ov
        .create(
            etc.inode,
            b"a",
            0o600,
            libc::O_WRONLY as u32,
            0,
            42,
            42,
        )
        .unwrap();
    ov.record_xattr_set(b"etc/a", b"user.k", b"v").unwrap();
    let link = ov.link(a.inode, etc.inode, b"a-link").unwrap();
    assert_eq!(link.attr.st_uid, 42);
    assert_eq!(link.attr.st_mode & 0o7777, 0o600);
    match ov.xattr_get(link.inode, b"user.k", 1).unwrap() {
        GetxattrReply::Value(v) => assert_eq!(v, b"v"),
        other => panic!("expected value, got {other:?}"),
    }
    assert_eq!(
        ov.rename(
            etc.inode,
            b"a",
            etc.inode,
            b"a-link",
            libc::RENAME_EXCHANGE as u32
        )
        .unwrap_err()
        .raw_os_error(),
        Some(libc::EINVAL)
    );
    let (_b, _h2, _) = ov
        .create(
            etc.inode,
            b"b",
            0o644,
            libc::O_WRONLY as u32,
            0,
            0,
            0,
        )
        .unwrap();
    ov.rename(etc.inode, b"a", etc.inode, b"b", 0).unwrap();
    let b = lookup(&mut ov, etc.inode, b"b").unwrap();
    assert_eq!(b.attr.st_uid, 42);
    assert_eq!(b.attr.st_mode & 0o7777, 0o600);
    match ov.xattr_get(b.inode, b"user.k", 1).unwrap() {
        GetxattrReply::Value(v) => assert_eq!(v, b"v"),
        other => panic!("expected value, got {other:?}"),
    }
    assert!(lookup(&mut ov, etc.inode, b"a").is_err());
    let fifo = ov
        .mknod(etc.inode, b"fifo", libc::S_IFIFO | 0o600, 0, 0, 42, 42)
        .unwrap();
    assert_eq!(fifo.attr.st_mode & libc::S_IFMT, libc::S_IFIFO);
    assert_eq!(fifo.attr.st_uid, 42);
    assert_eq!(
        ov.mknod(etc.inode, b"chr", libc::S_IFCHR | 0o600, 0, 0, 0, 0)
            .err()
            .expect("character device must be refused")
            .raw_os_error(),
        Some(libc::EPERM)
    );
    drop(ov);
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let b = lookup(&mut ov, etc.inode, b"b").unwrap();
    assert_eq!(b.attr.st_uid, 42);
    assert_eq!(b.attr.st_mode & 0o7777, 0o600);
    assert_eq!(
        lookup(&mut ov, etc.inode, b"fifo").unwrap().attr.st_mode & libc::S_IFMT,
        libc::S_IFIFO
    );
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn concurrent_overlay_metadata_operations_and_revoke_are_serialized() {
    use std::sync::{Arc, Barrier};
    let (vol, _ov) = fixture();
    let share = tmpdir();
    let cfg = crate::passthrough::Config {
        root_dir: share.to_string_lossy().to_string(),
        ..Default::default()
    };
    let inner = PassthroughFs::new(cfg).unwrap();
    let fs = Arc::new(SandswapFs::new(inner));
    fs.install_overlay(prepared_for_test(&vol), &vol).unwrap();
    let root_id = fs
        .state
        .lock()
        .unwrap()
        .overlay
        .as_ref()
        .unwrap()
        .root_id;
    let ctx = Context {
        uid: 0,
        gid: 0,
        pid: 0,
    };
    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for tid in 0..4u32 {
        let fs = fs.clone();
        let barrier = barrier.clone();
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            for i in 0..12u32 {
                let name_bytes = format!("f-{tid}-{i}\0");
                let name = Name::parse(name_bytes.as_bytes()).unwrap();
                let (e, h, _) = fs
                    .create(
                        ctx,
                        root_id,
                        &name,
                        0o600,
                        false,
                        libc::O_WRONLY as u32,
                        0o022,
                        Extensions::default(),
                    )
                    .unwrap();
                let (st, _) = fs.getattr(ctx, e.inode, None).unwrap();
                assert_eq!(st.st_mode & 0o7777, 0o600);
                if let Some(h) = h {
                    fs.release(ctx, e.inode, 0, h, false, false, None).unwrap();
                }
                fs.unlink(ctx, root_id, &name).unwrap();
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut readers = Vec::new();
    for _ in 0..3 {
        let fs = fs.clone();
        let stop = stop.clone();
        readers.push(std::thread::spawn(move || {
            let etc = Name::parse(b"etc\0").unwrap();
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = fs.lookup(ctx, root_id, &etc, None);
            }
        }));
    }
    std::thread::sleep(std::time::Duration::from_millis(5));
    fs.revoke_agent_state();
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for h in readers {
        h.join().unwrap();
    }
    assert!(fs.state.lock().unwrap().overlay.is_none());
    let _ = std::fs::remove_dir_all(vol);
    let _ = std::fs::remove_dir_all(share);
}

#[test]
fn structured_metadata_fuzz_never_panics_or_escapes_caps() {
    let (vol, mut ov) = fixture();
    ov.record_override(b"etc/hosts", |o| o.mode = Some(0o600))
        .unwrap();
    ov.record_xattr_set(b"etc/hosts", b"user.k", b"v").unwrap();
    ov.sync_meta();
    drop(ov);
    let meta = vol.join("rootfs-upper/.sandswap-meta");
    let base = std::fs::read(&meta).unwrap();
    let mut state: u64 = 0x6c62_3f19_a84d_57e1;
    for round in 0..80u32 {
        let mut data = base.clone();
        let flips = 1 + (round as usize % 4);
        for _ in 0..flips {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            if data.is_empty() {
                break;
            }
            let pos = (state as usize) % data.len();
            data[pos] ^= (state >> 33) as u8 | 1;
        }
        std::fs::write(&meta, &data).unwrap();
        if let Ok(mut ov) = Overlay::from_volume_dir(&vol) {
            let _ = ov.meta.get_override(b"etc/hosts");
            let _ = ov.meta.get_override(b"etc/fuzz-0-0");
            let _ = ov.meta.visible_count();
            let _ = ov.meta.compact();
        }
    }
    std::fs::write(&meta, &base).unwrap();
    let _ = std::fs::remove_dir_all(vol);
}
#[test]
fn metadata_path_and_record_size_boundaries() {
    let (vol, mut ov) = fixture();
    let max_path = vec![b'a'; MAX_PATH_LEN];
    assert!(valid_meta_path(&max_path));
    ov.meta
        .put_override(
            &max_path,
            &Override {
                mode: Some(0o600),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        ov.meta.get_override(&max_path).unwrap().unwrap().mode,
        Some(0o600)
    );
    let too_long = vec![b'a'; MAX_PATH_LEN + 1];
    assert!(!valid_meta_path(&too_long));
    assert_eq!(
        ov.meta
            .put_override(&too_long, &Override::default())
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EINVAL)
    );
    drop(ov);
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(
        ov.meta.get_override(&max_path).unwrap().unwrap().mode,
        Some(0o600)
    );
    drop(ov);

    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn metadata_xattr_name_value_and_aggregate_boundaries() {
    let (vol, mut ov) = fixture();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let hosts = lookup(&mut ov, etc.inode, b"hosts").unwrap();
    let max_name = vec![b'n'; MAX_XATTR_NAME];
    assert!(valid_meta_xattr_name(&max_name));
    assert!(!valid_meta_xattr_name(&vec![b'n'; MAX_XATTR_NAME + 1]));
    ov.xattr_set(hosts.inode, &max_name, b"v", 0).unwrap();
    match ov.xattr_get(hosts.inode, &max_name, 1).unwrap() {
        GetxattrReply::Value(v) => assert_eq!(v, b"v"),
        other => panic!("expected value, got {:?}", other),
    }
    let max_val = vec![7u8; MAX_XATTR_VALUE];
    ov.xattr_set(hosts.inode, b"user.maxval", &max_val, 0)
        .unwrap();
    match ov.xattr_get(hosts.inode, b"user.maxval", 0).unwrap() {
        GetxattrReply::Count(n) => assert_eq!(n as usize, MAX_XATTR_VALUE),
        other => panic!("expected count, got {:?}", other),
    }
    assert_eq!(
        ov.xattr_set(hosts.inode, b"user.big", &vec![1u8; MAX_XATTR_VALUE + 1], 0)
            .unwrap_err()
            .raw_os_error(),
        Some(libc::E2BIG)
    );

    let _ = std::fs::remove_dir_all(vol);
    // Aggregate xattr cap exact boundary via one full override on a clean
    // fixture (the previous xattrs count toward the global aggregate cap).
    let (vol, mut ov) = fixture();
    let mut xattrs = std::collections::HashMap::new();
    let mut used = 0usize;
    let mut i = 0u32;
    while used < MAX_XATTR_BYTES {
        let name = format!("user.k{i:02}").into_bytes();
        let overhead = xattr_entry_bytes(&name, &[]);
        let remaining = MAX_XATTR_BYTES - used;
        if remaining < overhead {
            break;
        }
        let val_len = (remaining - overhead).min(MAX_XATTR_VALUE);
        xattrs.insert(name, vec![i as u8; val_len]);
        used += overhead + val_len;
        i += 1;
    }
    assert_eq!(used, MAX_XATTR_BYTES, "failed to construct exact cap image");
    let exact = Override {
        xattrs,
        ..Default::default()
    };
    assert_eq!(override_xattr_bytes(&exact), MAX_XATTR_BYTES);
    ov.meta.put_override(b"etc/agg", &exact).unwrap();
    assert_eq!(ov.meta.live_xattr_bytes(), MAX_XATTR_BYTES as u64);
    let mut over = exact.clone();
    over.xattrs.insert(b"user.extra".to_vec(), Vec::new());
    assert_eq!(
        ov.meta
            .put_override(b"etc/agg", &over)
            .unwrap_err()
            .raw_os_error(),
        Some(libc::ENOSPC)
    );
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn metadata_header_compaction_failures_fail_closed_and_recover() {
    let (vol, mut ov) = fixture();
    ov.record_override(b"etc/hosts", |o| o.mode = Some(0o600))
        .unwrap();
    ov.meta.set_fail_compaction_for_test(true);
    assert!(ov.compact_meta().is_err());
    assert_eq!(ov_mode(&ov, b"etc/hosts"), Some(0o600));
    ov.meta.set_fail_compaction_for_test(false);
    ov.compact_meta().unwrap();
    drop(ov);
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(ov_mode(&ov, b"etc/hosts"), Some(0o600));
    let _ = std::fs::remove_dir_all(&vol);
}
#[test]
fn malformed_metadata_fails_closed_through_overlay_lookup() {
    let (vol, mut ov) = fixture();
    ov.record_override(b"etc/hosts", |o| o.mode = Some(0o600))
        .unwrap();
    ov.sync_meta();
    ov.compact_meta().unwrap();
    ov.meta.corrupt_root_page_for_test().unwrap();
    drop(ov);
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    let root = ov.root_id;
    let inodes_before = ov.inodes.len();
    let refs_before: u64 = ov.inodes.values().map(|i| i.lookup).sum();
    let res = (|| -> io::Result<()> {
        let etc = lookup(&mut ov, root, b"etc")?;
        let _ = lookup(&mut ov, etc.inode, b"hosts")?;
        Ok(())
    })();
    let err = res.expect_err("malformed metadata must fail overlay lookup");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert_eq!(ov.inodes.len(), inodes_before);
    assert_eq!(
        ov.inodes.values().map(|i| i.lookup).sum::<u64>(),
        refs_before
    );
    assert!(ov.check_meta().is_err());
    assert!(ov.finish_meta().is_err());
    let root_refs = ov.inodes[&root].lookup;
    assert!(ov.root_entry().is_err());
    assert_eq!(ov.inodes[&root].lookup, root_refs);
    drop(ov);
    let _ = std::fs::remove_dir_all(vol);
}
#[test]
fn field_updates_reuse_xattr_blob_without_compaction() {
    let (vol, mut ov) = fixture();
    let root = ov.root_id;
    ov.create(root, b"hot", 0o600, libc::O_RDWR as u32, 0, 0, 0)
        .unwrap();
    let mut ovr = ov.meta.get_override(b"hot").unwrap().unwrap();
    for i in 0..63 {
        ovr.xattrs.insert(
            format!("user.x{i}").into_bytes(),
            vec![7u8; MAX_XATTR_VALUE],
        );
    }
    ov.meta.put_override(b"hot", &ovr).unwrap();
    ov.compact_meta().unwrap();
    let meta_path = vol.join("rootfs-upper/.sandswap-meta");
    let before = std::fs::metadata(&meta_path).unwrap();
    let xb_before = ov.meta.live_xattr_bytes();
    for i in 0..100u32 {
        ov.record_override(b"hot", |o| o.mode = Some(0o600 + i % 2))
            .unwrap();
    }
    let after = std::fs::metadata(&meta_path).unwrap();
    assert_eq!(after.ino(), before.ino(), "field update must not compact");
    assert_eq!(
        ov.meta.live_xattr_bytes(),
        xb_before,
        "field update must not reprice unrelated xattrs"
    );
    assert!(
        after.len() - before.len() < 100 * 160,
        "field update grew the log by {} bytes",
        after.len() - before.len()
    );
    drop(ov);
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    let got = ov.meta.get_override(b"hot").unwrap().unwrap();
    assert_eq!(got.mode, Some(0o601));
    assert_eq!(got.xattrs.len(), 63);
    assert_eq!(got.xattrs[b"user.x0".as_slice()].len(), MAX_XATTR_VALUE);
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn metadata_limits_match_overlay_rw_specification() {
    assert_eq!(MAX_META_ENTRIES, 524_288);
    assert_eq!(MAX_SNAPSHOT_BYTES, 64 << 20);
    assert_eq!(MAX_XATTR_BYTES, 4 << 20);
}

#[test]
fn xattr_patch_chain_resolves_and_collapses_on_compaction() {
    let (vol, mut ov) = fixture();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let hosts = lookup(&mut ov, etc.inode, b"hosts").unwrap();
    for i in 0..70u32 {
        let value = format!("v{i}");
        ov.record_xattr_set(b"etc/hosts", b"user.chain", value.as_bytes())
            .unwrap();
        ov.record_xattr_set(
            b"etc/hosts",
            format!("user.k{i}").as_bytes(),
            b"x",
        )
        .unwrap();
    }
    let expect_val = |r: GetxattrReply, want: &[u8]| match r {
        GetxattrReply::Value(v) => assert_eq!(v, want),
        other => panic!("expected value, got {other:?}"),
    };
    expect_val(
        ov.xattr_get(hosts.inode, b"user.chain", 16).unwrap(),
        b"v69",
    );
    expect_val(
        ov.xattr_get(hosts.inode, b"user.k69", 1).unwrap(),
        b"x",
    );
    drop(ov);
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let hosts = lookup(&mut ov, etc.inode, b"hosts").unwrap();
    expect_val(
        ov.xattr_get(hosts.inode, b"user.chain", 16).unwrap(),
        b"v69",
    );
    ov.compact_meta().unwrap();
    drop(ov);
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let hosts = lookup(&mut ov, etc.inode, b"hosts").unwrap();
    expect_val(
        ov.xattr_get(hosts.inode, b"user.chain", 16).unwrap(),
        b"v69",
    );
    expect_val(ov.xattr_get(hosts.inode, b"user.k0", 1).unwrap(), b"x");
    ov.xattr_remove(hosts.inode, b"user.chain").unwrap();
    assert_eq!(
        ov.xattr_get(hosts.inode, b"user.chain", 16)
            .unwrap_err()
            .raw_os_error(),
        Some(libc::ENODATA)
    );
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn overlay_targeted_xattr_paths_do_not_materialize_full_override() {
    let (vol, mut ov) = fixture();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let hosts = lookup(&mut ov, etc.inode, b"hosts").unwrap();
    let big = vec![0x5Au8; MAX_XATTR_VALUE];
    for i in 0..63u32 {
        ov.record_xattr_set(
            b"etc/hosts",
            format!("user.x{}", i).as_bytes(),
            &big,
        )
        .unwrap();
    }
    ov.sync_meta();
    drop(ov);
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let hosts = lookup(&mut ov, etc.inode, b"hosts").unwrap();
    let (_, _, r0, ..) = ov.meta.io_stats();
    let GetxattrReply::Value(v) = ov
        .xattr_get(hosts.inode, b"user.x0", MAX_XATTR_VALUE as u32)
        .unwrap()
    else {
        panic!("expected xattr value");
    };
    assert_eq!(v.len(), MAX_XATTR_VALUE);
    let (_, _, r1, ..) = ov.meta.io_stats();
    assert!(
        r1.saturating_sub(r0) < 12,
        "targeted getxattr should not materialize all 63 xattr blobs (reads={})",
        r1 - r0
    );
    let ListxattrReply::Count(n) = ov.xattr_list(hosts.inode, 0).unwrap() else {
        panic!("expected count reply");
    };
    assert!(n > 0);
    let (_, _, r2, ..) = ov.meta.io_stats();
    assert_eq!(r2, r1, "cached listxattr should not read storage");
    let _ = std::fs::remove_dir_all(vol);
}

fn complete_overlay_fixture(entries_n: u32) -> (PathBuf, Overlay) {
    let (vol, mut ov) = fixture();
    let entries: Vec<(Vec<u8>, MetaFields)> = (0..entries_n)
        .map(|i| {
            (
                format!("etc/bulk/d{:04}/f{:06}", i / 1024, i % 1024).into_bytes(),
                MetaFields {
                    uid: Some(1000),
                    gid: Some(1000),
                    mode: Some(0o644),
                    redirect: None,
                },
            )
        })
        .collect();
    ov.meta.bulk_load_meta_for_test(entries).unwrap();
    ov.record_override(b"etc/hosts", |o| {
        o.uid = Some(1000);
        o.gid = Some(1000);
        o.mode = Some(0o640);
    })
    .unwrap();
    let big = vec![0x6Bu8; MAX_XATTR_VALUE];
    for i in 0..63u32 {
        ov.record_xattr_set(
            b"etc/hosts",
            format!("user.x{}", i).as_bytes(),
            &big,
        )
        .unwrap();
    }
    ov.sync_meta();
    drop(ov);
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    (vol, ov)
}

fn ov_bench_stats(mut v: Vec<u64>) -> (f64, f64, f64, f64) {
    if v.is_empty() {
        return (0.0, 0.0, 0.0, 0.0);
    }
    v.sort_unstable();
    let n = v.len();
    let avg = v.iter().map(|x| *x as f64).sum::<f64>() / n as f64;
    (avg, v[n / 2] as f64, v[(n * 99 / 100).min(n - 1)] as f64, v[n - 1] as f64)
}

#[test]
#[ignore]
fn overlay_cow_complete_benchmark() {
    use std::time::Instant;
    let entries_n = 523_700u32;
    let t_build = Instant::now();
    let (vol, mut ov) = complete_overlay_fixture(entries_n);
    let build_ms = t_build.elapsed().as_secs_f64() * 1000.0;
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let hosts = lookup(&mut ov, etc.inode, b"hosts").unwrap();

    let mut lookup_durs = Vec::with_capacity(10_000);
    for _ in 0..10_000 {
        let t = Instant::now();
        let _ = ov.lookup(etc.inode, b"hosts").unwrap();
        lookup_durs.push(t.elapsed().as_nanos() as u64);
    }
    let (lkavg, lkmed, lkp99, lkmax) = ov_bench_stats(lookup_durs);

    let mut durs = Vec::with_capacity(10_000);
    for _ in 0..10_000 {
        let t = Instant::now();
        let _ = ov.getattr(hosts.inode, None).unwrap();
        durs.push(t.elapsed().as_nanos() as u64);
    }
    let (gavg, gmed, gp99, gmax) = ov_bench_stats(durs);

    let mut attr = hosts.attr;
    let mut durs = Vec::with_capacity(5_000);
    for i in 0..5_000u32 {
        attr.st_mode = (attr.st_mode & libc::S_IFMT) | (0o640 + i % 2);
        let t = Instant::now();
        let _ = ov
            .setattr(hosts.inode, attr, None, SetattrValid::MODE)
            .unwrap();
        durs.push(t.elapsed().as_nanos() as u64);
    }
    let (savg, smed, sp99, smax) = ov_bench_stats(durs);

    let t = Instant::now();
    let GetxattrReply::Value(v0) = ov.xattr_get(hosts.inode, b"user.x0", MAX_XATTR_VALUE as u32).unwrap()
    else {
        panic!("expected value");
    };
    assert_eq!(v0.len(), MAX_XATTR_VALUE);
    let xget_cold_us = t.elapsed().as_nanos() as f64 / 1000.0;
    let mut durs = Vec::with_capacity(1000);
    for _ in 0..1000 {
        let t = Instant::now();
        let _ = ov.xattr_get(hosts.inode, b"user.x0", MAX_XATTR_VALUE as u32).unwrap();
        durs.push(t.elapsed().as_nanos() as u64);
    }
    let (xavg, xmed, xp99, xmax) = ov_bench_stats(durs);

    let mut durs = Vec::with_capacity(1000);
    for _ in 0..1000 {
        let t = Instant::now();
        let _ = ov.xattr_list(hosts.inode, 0).unwrap();
        durs.push(t.elapsed().as_nanos() as u64);
    }
    let (lavg, lmed, lp99, lmax) = ov_bench_stats(durs);

    let big = vec![0x7Au8; MAX_XATTR_VALUE];
    let mut durs = Vec::with_capacity(200);
    for i in 0..200u32 {
        let mut v = big.clone();
        v[0] = i as u8;
        let t = Instant::now();
        ov.xattr_set(hosts.inode, b"user.x0", &v, 0).unwrap();
        durs.push(t.elapsed().as_nanos() as u64);
    }
    let (xavg2, xmed2, xp992, xmax2) = ov_bench_stats(durs);

    // Guest create burst through the complete Overlay path.
    let dir = ov.mkdir(etc.inode, b"benchdir", 0o755, 0, 0, 0).unwrap();
    let (_, _, _, _, w0, _, _, _) = ov.meta.io_stats();
    let mut durs = Vec::with_capacity(400);
    let mut created_inodes = Vec::with_capacity(400);
    let t_burst = Instant::now();
    for i in 0..400u32 {
        let name = format!("f{:04}", i);
        let t = Instant::now();
        let (e, h, _) = ov
            .create(dir.inode, name.as_bytes(), 0o644, libc::O_WRONLY as u32, 0, 0, 0)
            .unwrap();
        created_inodes.push(e.inode);
        durs.push(t.elapsed().as_nanos() as u64);
        if let Some(h) = h {
            ov.handles.remove(&h);
        }
    }
    let burst_ms = t_burst.elapsed().as_secs_f64() * 1000.0;
    let (bt0, btmed, bt99, btmax) = ov_bench_stats(durs);
    let (_, _, _, _, w1, _, _, _) = ov.meta.io_stats();
    assert_eq!(w1, w0, "Overlay create burst must not write remote storage inline");
    let t = Instant::now();
    ov.sync_meta();
    let sync_ms = t.elapsed().as_secs_f64() * 1000.0;
    let (_, _, _, _, w2, wb2, commits, pages) = ov.meta.io_stats();

    let mut rng = 0x9E37_79B9_7F4A_7C15u64;
    let mut gdurs = Vec::with_capacity(5000);
    for _ in 0..5000 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let ino = created_inodes[(rng as usize) % created_inodes.len()];
        let t = Instant::now();
        let _ = ov.getattr(ino, None).unwrap();
        gdurs.push(t.elapsed().as_nanos() as u64);
    }
    let (rgavg, rgmed, rgp99, rgmax) = ov_bench_stats(gdurs);
    let mut sdurs = Vec::with_capacity(2000);
    for i in 0..2000u32 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let ino = created_inodes[(rng as usize) % created_inodes.len()];
        let mut a = hosts.attr;
        a.st_mode = (a.st_mode & libc::S_IFMT) | (0o644 + i % 2);
        let t = Instant::now();
        let _ = ov.setattr(ino, a, None, SetattrValid::MODE).unwrap();
        sdurs.push(t.elapsed().as_nanos() as u64);
    }
    let (rsavg, rsmed, rsp99, rsmax) = ov_bench_stats(sdurs);

    // Directory rename moves the metadata subtree without materializing xattrs.
    ov.xattr_set(created_inodes[0], b"user.dirtest", b"payload", 0)
        .unwrap();
    let t = Instant::now();
    ov.rename(etc.inode, b"benchdir", etc.inode, b"benchdir2", 0)
        .unwrap();
    let rename_ms = t.elapsed().as_secs_f64() * 1000.0;
    assert!(ov_mode(&ov, b"etc/benchdir2/f0399").is_some());
    let GetxattrReply::Value(dirtest) = ov
        .xattr_get(created_inodes[0], b"user.dirtest", 64)
        .unwrap()
    else {
        panic!("expected renamed xattr");
    };
    assert_eq!(dirtest, b"payload");

    // Unlink of a closed high-xattr file must not materialize all xattrs.
    let (unlink_entry, unlink_h, _) = ov
        .create(etc.inode, b"unlinkme", 0o644, libc::O_WRONLY as u32, 0, 0, 0)
        .unwrap();
    if let Some(h) = unlink_h {
        ov.handles.remove(&h);
    }
    let unlink_big = vec![0x7Au8; 60_000];
    ov.xattr_set(unlink_entry.inode, b"user.big", &unlink_big, 0)
        .unwrap();
    let t = Instant::now();
    ov.unlink(etc.inode, b"unlinkme").unwrap();
    let unlink_big_xattr_us = t.elapsed().as_nanos() as f64 / 1000.0;
    assert!(!ov_has(&ov, b"etc/unlinkme"));
    let _ = ov.meta.io_stats();

    // Hardlink copies metadata/xattr references without materializing values.
    let (hl_src, hl_h, _) = ov
        .create(etc.inode, b"hl-src", 0o600, libc::O_WRONLY as u32, 0, 42, 42)
        .unwrap();
    if let Some(h) = hl_h {
        ov.handles.remove(&h);
    }
    let hl_val = vec![0x33u8; 30_000];
    ov.xattr_set(hl_src.inode, b"user.link", &hl_val, 0).unwrap();
    let t = Instant::now();
    let hl_dst = ov.link(hl_src.inode, etc.inode, b"hl-dst").unwrap();
    let hardlink30k_us = t.elapsed().as_nanos() as f64 / 1000.0;
    let GetxattrReply::Value(got) = ov.xattr_get(hl_dst.inode, b"user.link", 30_000).unwrap() else {
        panic!("hardlink xattr missing");
    };
    assert_eq!(got, hl_val);

    // Open-handle unlink freezes only presentation fields, not 4 MiB xattrs.
    let (hosts_h, _) = ov
        .open_file(hosts.inode, libc::O_RDONLY as u32)
        .unwrap();
    let hosts_h = hosts_h.expect("hosts handle");
    let t = Instant::now();
    ov.unlink(etc.inode, b"hosts").unwrap();
    let unlink_open_big_xattr_us = t.elapsed().as_nanos() as f64 / 1000.0;
    let (st, _) = ov.getattr(hosts.inode, Some(hosts_h)).unwrap();
    assert_eq!(st.st_mode & 0o7777, 0o641);

    eprintln!(
        "OVERLAY_COW_MAX build_ms={build_ms:.1} lookup_ns={lkavg:.0}/{lkmed:.0}/{lkp99:.0}/{lkmax:.0} getattr_hot_ns={gavg:.0}/{gmed:.0}/{gp99:.0}/{gmax:.0} \\
setattr_hot_ns={savg:.0}/{smed:.0}/{sp99:.0}/{smax:.0} getattr_random400_ns={rgavg:.0}/{rgmed:.0}/{rgp99:.0}/{rgmax:.0} setattr_random400_ns={rsavg:.0}/{rsmed:.0}/{rsp99:.0}/{rsmax:.0} \\
xattr_get64k_cold_us={xget_cold_us:.1} xattr_get64k_ns={xavg:.0}/{xmed:.0}/{xp99:.0}/{xmax:.0} \\
xattr_list_ns={lavg:.0}/{lmed:.0}/{lp99:.0}/{lmax:.0} xattr_set64k_ns={xavg2:.0}/{xmed2:.0}/{xp992:.0}/{xmax2:.0} \\
create400_ms={burst_ms:.2} create_ns={bt0:.0}/{btmed:.0}/{bt99:.0}/{btmax:.0} sync_ms={sync_ms:.2} remote_writes={}->{}->{} remote_write_bytes_delta={} commits={} pages={} rename_dir_ms={rename_ms:.2} unlink_big_xattr_us={unlink_big_xattr_us:.1} hardlink30k_us={hardlink30k_us:.1} unlink_open_big_xattr_us={unlink_open_big_xattr_us:.1}",
        w0, w1, w2, wb2, commits, pages
    );
    drop(ov);
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
#[ignore]
fn overlay_cow_complete_1ms_probe() {
    use std::time::Instant;
    let entries_n = 523_700u32;
    let (vol, mut ov) = complete_overlay_fixture(entries_n);
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let hosts = lookup(&mut ov, etc.inode, b"hosts").unwrap();
    cow::set_cow_test_io_delay_us(1000);
    let t = Instant::now();
    let _ = ov.getattr(hosts.inode, None).unwrap();
    let getattr_cached_us = t.elapsed().as_secs_f64() * 1e6;
    let mut attr = hosts.attr;
    let t = Instant::now();
    for i in 0..100u32 {
        attr.st_mode = (attr.st_mode & libc::S_IFMT) | (0o640 + i % 2);
        ov.setattr(hosts.inode, attr, None, SetattrValid::MODE).unwrap();
    }
    let setattr_hot_us = t.elapsed().as_secs_f64() * 1e6 / 100.0;
    let t = Instant::now();
    let _ = ov.xattr_list(hosts.inode, 0).unwrap();
    let xattr_list_cold_ms = t.elapsed().as_secs_f64() * 1000.0;
    let t = Instant::now();
    let _ = ov.xattr_list(hosts.inode, 0).unwrap();
    let xattr_list_warm_us = t.elapsed().as_secs_f64() * 1e6;
    let t = Instant::now();
    let GetxattrReply::Value(v) = ov.xattr_get(hosts.inode, b"user.x0", MAX_XATTR_VALUE as u32).unwrap() else {
        panic!("expected value");
    };
    assert_eq!(v.len(), MAX_XATTR_VALUE);
    let xattr_get_cold_ms = t.elapsed().as_secs_f64() * 1000.0;
    let t = Instant::now();
    let _ = ov.xattr_get(hosts.inode, b"user.x0", MAX_XATTR_VALUE as u32).unwrap();
    let xattr_get_warm_us = t.elapsed().as_secs_f64() * 1e6;
    let dir = ov.mkdir(etc.inode, b"pkgdir", 0o755, 0, 0, 0).unwrap();
    let (_, _, _, _, w0, _, _, _) = ov.meta.io_stats();
    let t = Instant::now();
    for i in 0..300u32 {
        let name = format!("f{:04}", i);
        let (_, h, _) = ov
            .create(dir.inode, name.as_bytes(), 0o644, libc::O_WRONLY as u32, 0, 0, 0)
            .unwrap();
        if let Some(h) = h {
            ov.handles.remove(&h);
        }
    }
    let create300_ms = t.elapsed().as_secs_f64() * 1000.0;
    let (_, _, _, _, w1, _, _, _) = ov.meta.io_stats();
    assert_eq!(w1, w0, "cached/local create burst must not write remote storage");
    let t = Instant::now();
    ov.sync_meta();
    let sync_ms = t.elapsed().as_secs_f64() * 1000.0;
    let (_, _, _, _, w2, wb2, commits, pages) = ov.meta.io_stats();
    eprintln!(
        "OVERLAY_COW_1MS getattr_cached_us={getattr_cached_us:.2} setattr_hot_us={setattr_hot_us:.2} xattr_get64k_cold_ms={xattr_get_cold_ms:.2} xattr_get64k_warm_us={xattr_get_warm_us:.2} xattr_list_cold_ms={xattr_list_cold_ms:.2} xattr_list_warm_us={xattr_list_warm_us:.2} create300_ms={create300_ms:.2} sync_ms={sync_ms:.2} remote_writes={w0}->{w1}->{w2} write_bytes={wb2} commits={commits} pages={pages}"
    );
    cow::set_cow_test_io_delay_us(0);
    drop(ov);
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn overlay_hardlink_shares_large_xattr_extents_and_metadata() {
    let (vol, mut ov) = fixture();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let big = vec![0x3Cu8; 60_000];
    let (a, h, _) = ov
        .create(etc.inode, b"a", 0o600, libc::O_WRONLY as u32, 0, 42, 42)
        .unwrap();
    if let Some(h) = h {
        ov.handles.remove(&h);
    }
    ov.record_xattr_set(b"etc/a", b"user.big", &big).unwrap();
    ov.record_xattr_set(b"etc/a", b"user.small", b"v").unwrap();
    ov.sync_meta();
    drop(ov);

    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let a = lookup(&mut ov, etc.inode, b"a").unwrap();
    let link = ov.link(a.inode, etc.inode, b"a-link").unwrap();
    assert_eq!(link.attr.st_uid, 42);
    assert_eq!(link.attr.st_mode & 0o7777, 0o600);
    let GetxattrReply::Value(v) = ov
        .xattr_get(link.inode, b"user.big", 60_000)
        .unwrap()
    else {
        panic!("expected link xattr");
    };
    assert_eq!(v, big);
    ov.sync_meta();
    drop(ov);

    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let a = lookup(&mut ov, etc.inode, b"a").unwrap();
    let link = lookup(&mut ov, etc.inode, b"a-link").unwrap();
    // Hard links share the same virtual metadata and xattrs.
    ov.xattr_set(a.inode, b"user.big", b"new-value", 0).unwrap();
    let GetxattrReply::Value(link_val) = ov
        .xattr_get(link.inode, b"user.big", 60_000)
        .unwrap()
    else {
        panic!("expected link xattr");
    };
    assert_eq!(link_val, b"new-value");
    // Removing the source path leaves the shared inode metadata on the link.
    ov.unlink(etc.inode, b"a").unwrap();
    let GetxattrReply::Value(link_val) = ov
        .xattr_get(link.inode, b"user.big", 60_000)
        .unwrap()
    else {
        panic!("expected link xattr");
    };
    assert_eq!(link_val, b"new-value");
    let ListxattrReply::Count(n) = ov.xattr_list(link.inode, 0).unwrap() else {
        panic!("expected count");
    };
    assert!(n > 0);
    ov.compact_meta().unwrap();
    drop(ov);

    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let link = lookup(&mut ov, etc.inode, b"a-link").unwrap();
    let GetxattrReply::Value(link_val) = ov
        .xattr_get(link.inode, b"user.big", 60_000)
        .unwrap()
    else {
        panic!("expected link xattr after compact");
    };
    assert_eq!(link_val, b"new-value");
    drop(ov);
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn hardlink_metadata_shares_after_reopen_and_acl_writes_are_refused() {
    let (vol, mut ov) = fixture();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let (a, _h, _) = ov
        .create(etc.inode, b"a", 0o664, libc::O_WRONLY as u32, 0, 0, 0)
        .unwrap();
    ov.xattr_set(a.inode, b"user.k", b"v1", 0).unwrap();
    ov.link(a.inode, etc.inode, b"b").unwrap();
    let mut attr = a.attr;
    attr.st_mode = (attr.st_mode & libc::S_IFMT) | 0o600;
    attr.st_uid = 1234;
    attr.st_gid = 4321;
    ov.setattr(
        a.inode,
        attr,
        None,
        SetattrValid::MODE | SetattrValid::UID | SetattrValid::GID,
    )
    .unwrap();
    ov.xattr_set(a.inode, b"user.k", b"v2", 0).unwrap();
    assert_eq!(
        ov.xattr_set(a.inode, b"system.posix_acl_access", b"acl", 0)
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EOPNOTSUPP)
    );
    assert_eq!(
        ov.xattr_remove(a.inode, b"system.posix_acl_default")
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EOPNOTSUPP)
    );
    let ListxattrReply::Count(count) = ov.xattr_list(a.inode, 0).unwrap() else {
        panic!("expected xattr count");
    };
    assert_eq!(count as usize, b"user.k".len() + 1);
    ov.sync_meta();
    drop(ov);

    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let a = lookup(&mut ov, etc.inode, b"a").unwrap();
    let b = lookup(&mut ov, etc.inode, b"b").unwrap();
    for entry in [&a, &b] {
        assert_eq!(entry.attr.st_mode & 0o7777, 0o600);
        assert_eq!((entry.attr.st_uid, entry.attr.st_gid), (1234, 4321));
    }
    let GetxattrReply::Value(value) = ov.xattr_get(b.inode, b"user.k", 8).unwrap() else {
        panic!("expected xattr");
    };
    assert_eq!(value, b"v2");
    // Mutations through either alias update both names, including after
    // rename and unlink of the other name.
    ov.xattr_set(b.inode, b"user.k", b"v3", 0).unwrap();
    ov.rename(etc.inode, b"a", etc.inode, b"c", 0).unwrap();
    let c = lookup(&mut ov, etc.inode, b"c").unwrap();
    let GetxattrReply::Value(value) = ov.xattr_get(c.inode, b"user.k", 8).unwrap() else {
        panic!("expected xattr");
    };
    assert_eq!(value, b"v3");
    ov.unlink(etc.inode, b"b").unwrap();
    let GetxattrReply::Value(value) = ov.xattr_get(c.inode, b"user.k", 8).unwrap() else {
        panic!("expected xattr");
    };
    assert_eq!(value, b"v3");
    ov.sync_meta();
    drop(ov);
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let c = lookup(&mut ov, etc.inode, b"c").unwrap();
    let GetxattrReply::Value(value) = ov.xattr_get(c.inode, b"user.k", 8).unwrap() else {
        panic!("expected persisted xattr");
    };
    assert_eq!(value, b"v3");
    drop(ov);
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn overlay_open_handle_unlink_does_not_materialize_large_xattr() {
    let (vol, mut ov) = fixture();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let (entry, h, _) = ov
        .create(
            etc.inode,
            b"openme",
            0o600,
            libc::O_RDONLY as u32,
            0,
            42,
            42,
        )
        .unwrap();
    let h = h.expect("open handle");
    let big = vec![0x44u8; 60_000];
    ov.xattr_set(entry.inode, b"user.big", &big, 0).unwrap();
    ov.sync_meta();
    // Close the file and reopen everything so the metadata caches are cold.
    ov.handles.remove(&h);
    drop(ov);
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let openme = lookup(&mut ov, etc.inode, b"openme").unwrap();
    let (h, _) = ov.open_file(openme.inode, libc::O_RDONLY as u32).unwrap();
    let h = h.expect("open handle");
    let (_, _, _, rbytes0, ..) = ov.meta.io_stats();
    ov.unlink(etc.inode, b"openme").unwrap();
    let (_, _, _, rbytes1, ..) = ov.meta.io_stats();
    assert!(
        rbytes1.saturating_sub(rbytes0) < big.len() as u64,
        "unlink must not read the large xattr value ({})",
        rbytes1 - rbytes0
    );
    // The open fd still presents the frozen owner/mode snapshot.
    let (st, _) = ov.getattr(openme.inode, Some(h)).unwrap();
    assert_eq!(st.st_uid, 42);
    assert_eq!(st.st_mode & 0o7777, 0o600);
    drop(ov);
    let _ = std::fs::remove_dir_all(vol);
}

fn cross_prepare_volume() -> PathBuf {
    let (vol, mut ov) = fixture();
    let entries: Vec<(Vec<u8>, MetaFields)> = (0..523_700u32)
        .map(|i| {
            (
                format!("etc/bulk/d{:04}/f{:06}", i / 1024, i % 1024).into_bytes(),
                MetaFields {
                    uid: Some(1000),
                    gid: Some(1000),
                    mode: Some(0o644),
                    redirect: None,
                },
            )
        })
        .collect();
    ov.meta.bulk_load_meta_for_test(entries).unwrap();
    ov.record_override(b"etc/hosts", |o| {
        o.uid = Some(1000);
        o.gid = Some(1000);
        o.mode = Some(0o640);
    })
    .unwrap();
    let big = vec![0x6Bu8; MAX_XATTR_VALUE];
    for i in 0..63u32 {
        ov.record_xattr_set(
            b"etc/hosts",
            format!("user.x{}", i).as_bytes(),
            &big,
        )
        .unwrap();
    }
    ov.sync_meta();
    drop(ov);
    vol
}

fn cross_stats(mut v: Vec<u64>) -> (f64, f64, f64, f64) {
    if v.is_empty() {
        return (0.0, 0.0, 0.0, 0.0);
    }
    v.sort_unstable();
    let n = v.len();
    let avg = v.iter().map(|x| *x as f64).sum::<f64>() / n as f64;
    (avg, v[n / 2] as f64, v[(n * 99 / 100).min(n - 1)] as f64, v[n - 1] as f64)
}

fn cross_evict_meta(vol: &Path) {
    use std::os::unix::io::AsRawFd;
    let path = vol.join("rootfs-upper/.sandswap-meta");
    if let Ok(f) = File::open(&path) {
        unsafe {
            libc::posix_fadvise(f.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED);
        }
    }
}

#[test]
#[ignore]
fn cross_complete_max_spec_benchmark() {
    use std::time::Instant;
    let t_prep = Instant::now();
    let vol = cross_prepare_volume();
    let prep_ms = t_prep.elapsed().as_secs_f64() * 1000.0;

    cross_evict_meta(&vol);
    let t = Instant::now();
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    let cold_attach_us = t.elapsed().as_nanos() as f64 / 1000.0;
    let t = Instant::now();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let hosts = lookup(&mut ov, etc.inode, b"hosts").unwrap();
    let cold_first_lookup_us = t.elapsed().as_nanos() as f64 / 1000.0;
    let t = Instant::now();
    let _ = ov.getattr(hosts.inode, None).unwrap();
    let cold_first_getattr_us = t.elapsed().as_nanos() as f64 / 1000.0;

    let mut durs = Vec::with_capacity(10_000);
    for _ in 0..10_000 {
        let t = Instant::now();
        let _ = ov.lookup(etc.inode, b"hosts").unwrap();
        durs.push(t.elapsed().as_nanos() as u64);
    }
    let (lkavg, lkmed, lkp99, lkmax) = cross_stats(durs);

    let mut durs = Vec::with_capacity(10_000);
    for _ in 0..10_000 {
        let t = Instant::now();
        let _ = ov.getattr(hosts.inode, None).unwrap();
        durs.push(t.elapsed().as_nanos() as u64);
    }
    let (gavg, gmed, gp99, gmax) = cross_stats(durs);

    let mut attr = hosts.attr;
    let mut durs = Vec::with_capacity(5_000);
    for i in 0..5_000u32 {
        attr.st_mode = (attr.st_mode & libc::S_IFMT) | (0o640 + i % 2);
        let t = Instant::now();
        let _ = ov
            .setattr(hosts.inode, attr, None, SetattrValid::MODE)
            .unwrap();
        durs.push(t.elapsed().as_nanos() as u64);
    }
    let (savg, smed, sp99, smax) = cross_stats(durs);

    let t = Instant::now();
    let GetxattrReply::Value(v0) = ov
        .xattr_get(hosts.inode, b"user.x0", MAX_XATTR_VALUE as u32)
        .unwrap()
    else {
        panic!("expected value");
    };
    assert_eq!(v0.len(), MAX_XATTR_VALUE);
    let xattr_get_cold_us = t.elapsed().as_nanos() as f64 / 1000.0;
    let mut durs = Vec::with_capacity(100);
    for _ in 0..100 {
        let t = Instant::now();
        let _ = ov
            .xattr_get(hosts.inode, b"user.x0", MAX_XATTR_VALUE as u32)
            .unwrap();
        durs.push(t.elapsed().as_nanos() as u64);
    }
    let (xavg, xmed, xp99, xmax) = cross_stats(durs);

    let mut durs = Vec::with_capacity(100);
    for _ in 0..100 {
        let t = Instant::now();
        let _ = ov.xattr_list(hosts.inode, 0).unwrap();
        durs.push(t.elapsed().as_nanos() as u64);
    }
    let (lavg, lmed, lp99, lmax) = cross_stats(durs);

    let big = vec![0x7Au8; MAX_XATTR_VALUE];
    let mut durs = Vec::with_capacity(50);
    for i in 0..50u32 {
        let mut v = big.clone();
        v[0] = i as u8;
        let t = Instant::now();
        ov.xattr_set(hosts.inode, b"user.x0", &v, 0).unwrap();
        durs.push(t.elapsed().as_nanos() as u64);
    }
    let (xavg2, xmed2, xp992, xmax2) = cross_stats(durs);

    let dir = ov.mkdir(etc.inode, b"benchdir", 0o755, 0, 0, 0).unwrap();
    let mut durs = Vec::with_capacity(400);
    let mut created_inodes = Vec::with_capacity(400);
    let t_burst = Instant::now();
    for i in 0..400u32 {
        let name = format!("f{:04}", i);
        let t = Instant::now();
        let (e, h, _) = ov
            .create(dir.inode, name.as_bytes(), 0o644, libc::O_WRONLY as u32, 0, 0, 0)
            .unwrap();
        created_inodes.push(e.inode);
        durs.push(t.elapsed().as_nanos() as u64);
        if let Some(h) = h {
            ov.handles.remove(&h);
        }
    }
    let create400_ms = t_burst.elapsed().as_secs_f64() * 1000.0;
    let (btavg, btmed, btp99, btmax) = cross_stats(durs);

    let t = Instant::now();
    ov.sync_meta();
    let sync_ms = t.elapsed().as_secs_f64() * 1000.0;

    let mut rng = 0x9E37_79B9_7F4A_7C15u64;
    let mut gdurs = Vec::with_capacity(5000);
    for _ in 0..5000 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let ino = created_inodes[(rng as usize) % created_inodes.len()];
        let t = Instant::now();
        let _ = ov.getattr(ino, None).unwrap();
        gdurs.push(t.elapsed().as_nanos() as u64);
    }
    let (rgavg, rgmed, rgp99, rgmax) = cross_stats(gdurs);
    let mut sdurs = Vec::with_capacity(2000);
    for i in 0..2000u32 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let ino = created_inodes[(rng as usize) % created_inodes.len()];
        let mut a = hosts.attr;
        a.st_mode = (a.st_mode & libc::S_IFMT) | (0o644 + i % 2);
        let t = Instant::now();
        let _ = ov.setattr(ino, a, None, SetattrValid::MODE).unwrap();
        sdurs.push(t.elapsed().as_nanos() as u64);
    }
    let (rsavg, rsmed, rsp99, rsmax) = cross_stats(sdurs);

    ov.xattr_set(created_inodes[0], b"user.dirtest", b"payload", 0)
        .unwrap();
    let t = Instant::now();
    ov.rename(etc.inode, b"benchdir", etc.inode, b"benchdir2", 0)
        .unwrap();
    let rename_dir_ms = t.elapsed().as_secs_f64() * 1000.0;
    let moved = lookup(&mut ov, etc.inode, b"benchdir2").unwrap();
    assert_eq!(moved.attr.st_mode & libc::S_IFMT, libc::S_IFDIR);
    let GetxattrReply::Value(dirtest) = ov
        .xattr_get(created_inodes[0], b"user.dirtest", 64)
        .unwrap()
    else {
        panic!("expected renamed xattr");
    };
    assert_eq!(dirtest, b"payload");

    let (unlink_entry, unlink_h, _) = ov
        .create(etc.inode, b"unlinkme", 0o644, libc::O_WRONLY as u32, 0, 0, 0)
        .unwrap();
    if let Some(h) = unlink_h {
        ov.handles.remove(&h);
    }
    let unlink_big = vec![0x7Au8; 60_000];
    ov.xattr_set(unlink_entry.inode, b"user.big", &unlink_big, 0)
        .unwrap();
    let t = Instant::now();
    ov.unlink(etc.inode, b"unlinkme").unwrap();
    let unlink_big_xattr_us = t.elapsed().as_nanos() as f64 / 1000.0;
    assert!(lookup(&mut ov, etc.inode, b"unlinkme").is_err());

    let (hl_src, hl_h, _) = ov
        .create(etc.inode, b"hl-src", 0o600, libc::O_WRONLY as u32, 0, 42, 42)
        .unwrap();
    if let Some(h) = hl_h {
        ov.handles.remove(&h);
    }
    let hl_val = vec![0x33u8; 30_000];
    ov.xattr_set(hl_src.inode, b"user.link", &hl_val, 0).unwrap();
    let t = Instant::now();
    let hl_dst = ov.link(hl_src.inode, etc.inode, b"hl-dst").unwrap();
    let hardlink30k_us = t.elapsed().as_nanos() as f64 / 1000.0;
    let GetxattrReply::Value(got) = ov
        .xattr_get(hl_dst.inode, b"user.link", 30_000)
        .unwrap()
    else {
        panic!("hardlink xattr missing");
    };
    assert_eq!(got, hl_val);

    let (hosts_h, _) = ov.open_file(hosts.inode, libc::O_RDONLY as u32).unwrap();
    let hosts_h = hosts_h.expect("hosts handle");
    let t = Instant::now();
    ov.unlink(etc.inode, b"hosts").unwrap();
    let unlink_open_big_xattr_us = t.elapsed().as_nanos() as f64 / 1000.0;
    let (st, _) = ov.getattr(hosts.inode, Some(hosts_h)).unwrap();
    assert!(st.st_mode & 0o7777 != 0);

    let t = Instant::now();
    ov.sync_meta();
    let detach_sync_ms = t.elapsed().as_secs_f64() * 1000.0;
    drop(ov);
    cross_evict_meta(&vol);
    let t = Instant::now();
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    let cold_reattach_us = t.elapsed().as_nanos() as f64 / 1000.0;
    let t = Instant::now();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let _ = lookup(&mut ov, etc.inode, b"benchdir2").unwrap();
    let cold_reattach_lookup_us = t.elapsed().as_nanos() as f64 / 1000.0;
    let t = Instant::now();
    ov.compact_meta().unwrap();
    let compact_ms = t.elapsed().as_secs_f64() * 1000.0;

    eprintln!(
        "CROSS_MAX prep_ms={prep_ms:.1} cold_attach_us={cold_attach_us:.1} cold_first_lookup_us={cold_first_lookup_us:.1} cold_first_getattr_us={cold_first_getattr_us:.1} \
lookup_ns={lkavg:.0}/{lkmed:.0}/{lkp99:.0}/{lkmax:.0} getattr_hot_ns={gavg:.0}/{gmed:.0}/{gp99:.0}/{gmax:.0} \
setattr_hot_ns={savg:.0}/{smed:.0}/{sp99:.0}/{smax:.0} getattr_random400_ns={rgavg:.0}/{rgmed:.0}/{rgp99:.0}/{rgmax:.0} \
setattr_random400_ns={rsavg:.0}/{rsmed:.0}/{rsp99:.0}/{rsmax:.0} xattr_get64k_cold_us={xattr_get_cold_us:.1} \
xattr_get64k_ns={xavg:.0}/{xmed:.0}/{xp99:.0}/{xmax:.0} xattr_list_ns={lavg:.0}/{lmed:.0}/{lp99:.0}/{lmax:.0} \
xattr_set64k_ns={xavg2:.0}/{xmed2:.0}/{xp992:.0}/{xmax2:.0} create400_ms={create400_ms:.2} create_ns={btavg:.0}/{btmed:.0}/{btp99:.0}/{btmax:.0} \
sync_ms={sync_ms:.2} detach_sync_ms={detach_sync_ms:.2} rename_dir_ms={rename_dir_ms:.2} unlink_big_xattr_us={unlink_big_xattr_us:.1} \
hardlink30k_us={hardlink30k_us:.1} unlink_open_big_xattr_us={unlink_open_big_xattr_us:.1} \
cold_reattach_us={cold_reattach_us:.1} cold_reattach_lookup_us={cold_reattach_lookup_us:.1} compact_ms={compact_ms:.2}"
    );
    drop(ov);
    let _ = std::fs::remove_dir_all(vol);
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

fn expect_errno<T>(result: io::Result<T>, expected: i32) {
    assert_eq!(
        result.err().expect("operation succeeded").raw_os_error(),
        Some(expected)
    );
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
    drop(ov);
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    for p in [b"etc/hosts".as_slice(), b"etc/virtual"] {
        assert_eq!(ov_mode(&ov, p), Some(0o600));
    }
    drop(ov);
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
        ov.sync_meta().unwrap();
        let mut ov = Overlay::from_volume_dir(&vol).unwrap();
        let dir = root_lookup(&mut ov, target).unwrap();
        ov.lookup(dir.inode, b"hosts").unwrap();
        assert!(ov.lookup(dir.inode, b"child").is_err());
        assert!(root_lookup(&mut ov, b"etc").is_err());
        let root = ov.root_id;
        ov.mkdir(root, b"etc", 0o700, 0, 0, 0).unwrap();
        ov.rename(root, b"etc", root, b"new", 0).unwrap();
        assert!(ov.meta.get_redirect(b"new").unwrap().is_none());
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
fn rename_and_mkdir_refusals_preserve_merged_namespace_and_metadata() {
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
    // Reject a malformed marker after the old-name whiteout staging.
    std::fs::create_dir(vol.join("rootfs-upper/.wh.blocked")).unwrap();
    assert_eq!(
        ov.rename(root, b"etc", root, b"blocked", 0)
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EINVAL)
    );
    assert!(!ov.has_whiteout(b"", b"etc").unwrap());
    assert!(ov.is_opaque(b"empty").unwrap());
    // The same malformed marker makes the last step of mkdir fail.
    assert!(ov.mkdir(root, b"blocked", 0o700, 0, 0, 0).is_err());
    assert!(!vol.join("rootfs-upper/blocked").exists());
    assert_eq!(std::fs::read(&meta).unwrap(), before);
    std::fs::remove_dir_all(vol).unwrap();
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
                ov.sync_meta().unwrap();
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
        ov.sync_meta().unwrap();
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
    let st = ov.getattr(dst.inode, None).unwrap().0;
    assert_eq!(
        (st.st_uid, st.st_gid, st.st_mode & 0o7777, st.st_size),
        (10, 11, 0o640, 15)
    );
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
fn deleted_open_inode_getattr_works_without_handle() {
    let (_, mut ov) = fixture();
    let root = ov.root_id;
    let (old, handle, _) = ov
        .create(root, b"file", 0o640, libc::O_RDWR as u32, 0, 10, 11)
        .unwrap();
    let handle = handle.unwrap();
    ov.unlink(root, b"file").unwrap();
    let (st, _) = ov.getattr(old.inode, None).unwrap();
    assert_eq!(
        (st.st_mode & 0o7777, st.st_uid, st.st_gid),
        (0o640, 10, 11)
    );
    let (new, _, _) = ov
        .create(root, b"file", 0o600, libc::O_RDWR as u32, 0, 20, 21)
        .unwrap();
    let (st, _) = ov.getattr(old.inode, None).unwrap();
    assert_eq!(
        (st.st_mode & 0o7777, st.st_uid, st.st_gid),
        (0o640, 10, 11)
    );
    assert_eq!(ov.getattr(new.inode, None).unwrap().0.st_mode & 0o7777, 0o600);
    // Once the only handle is closed, the deleted nodeid is no longer usable.
    ov.handles.remove(&handle);
    assert_eq!(
        ov.getattr(old.inode, None).unwrap_err().raw_os_error(),
        Some(libc::ENOENT)
    );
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
    let st = ov.setattr(old.inode, attr, None, valid).unwrap().0;
    assert_eq!((st.st_mode & 0o7777, st.st_uid), (0o400, 42));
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
fn failed_copy_up_preserves_file_and_directory_whiteouts() {
    let (vol, mut ov) = fixture();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    ov.unlink(etc.inode, b"hosts").unwrap();
    let upper = vol.join("rootfs-upper");
    std::fs::write(upper.join(".wh.usr"), b"").unwrap();
    let before = std::fs::read(upper.join(".sandswap-meta")).unwrap();
    let (_, meta_bytes, xattr_bytes) = ov.meta.usage_for_test();
    ov.meta
        .set_usage_for_test(MAX_META_ENTRIES as u32, meta_bytes, xattr_bytes);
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
fn malformed_whiteout_rolls_back_created_objects_and_metadata() {
    let (vol, mut ov) = fixture();
    let root = ov.root_id;
    let (src, _, _) = ov
        .create(root, b"src", 0o600, libc::O_RDWR as u32, 0, 1, 2)
        .unwrap();
    let upper = vol.join("rootfs-upper");
    std::fs::create_dir(upper.join(".wh.blocked")).unwrap();
    let before = std::fs::read(upper.join(".sandswap-meta")).unwrap();
    let usage = ov.meta.usage_for_test();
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
        assert_eq!(ov.meta.usage_for_test(), usage);
        assert_eq!(std::fs::read(upper.join(".sandswap-meta")).unwrap(), before);
    }
}

#[test]
fn temp_collision_and_failed_rename_rollback() {
    use std::ffi::OsStr;
    let (vol, mut ov) = fixture();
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
    let mut staged = false;
    let result = ov.with_meta(
        |_| Ok(()),
        |dir| {
            with_staged_entry(dir, Some(b"dest"), false, || {
                staged = true;
                std::fs::write(upper.join("dest"), b"other")?;
                Err(einval())
            })
        },
    );
    assert!(staged);
    expect_errno(result, libc::EIO);
    assert_eq!(std::fs::read(upper.join("dest")).unwrap(), b"other");
    assert_guard_blocks_reuse(vol, ov, libc::EIO);
}

#[test]
fn rename_no_replace_fallback_covers_files_dirs_and_collisions() {
    let (vol, mut ov) = fixture();
    let upper = vol.join("rootfs-upper");
    std::fs::write(upper.join("src"), b"new").unwrap();
    rename_no_replace_fallback(&ov.upper, b"src", b"dst").unwrap();
    assert!(!upper.join("src").exists());

    std::fs::write(upper.join("src"), b"other").unwrap();
    expect_errno(
        rename_no_replace_fallback(&ov.upper, b"src", b"dst"),
        libc::EEXIST,
    );
    assert_eq!(std::fs::read(upper.join("src")).unwrap(), b"other");
    assert_eq!(std::fs::read(upper.join("dst")).unwrap(), b"new");

    std::fs::create_dir(upper.join("dir")).unwrap();
    std::fs::write(upper.join("dir/file"), b"kept").unwrap();
    rename_no_replace_fallback(&ov.upper, b"dir", b"moved").unwrap();
    assert!(!upper.join("dir").exists());
    std::fs::create_dir(upper.join("empty")).unwrap();
    expect_errno(
        rename_no_replace_fallback(&ov.upper, b"moved", b"empty"),
        libc::EEXIST,
    );
    assert!(upper.join("empty").is_dir());
    assert_eq!(std::fs::read(upper.join("moved/file")).unwrap(), b"kept");

    let root = ov.root_id;
    ov.rename(root, b"src", root, b"renamed", libc::RENAME_NOREPLACE)
        .unwrap();
    assert_eq!(std::fs::read(upper.join("renamed")).unwrap(), b"other");
    drop(ov);
    std::fs::remove_dir_all(vol).unwrap();
}


#[test]
fn copy_up_quota_failure_cleans_both_temporary_paths() {
    let (vol, mut ov) = fixture();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let hosts = ov.lookup(etc.inode, b"hosts").unwrap();
    let (_, meta_bytes, xattr_bytes) = ov.meta.usage_for_test();
    ov.meta
        .set_usage_for_test(MAX_META_ENTRIES as u32, meta_bytes, xattr_bytes);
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
        let fields = ov.meta.get_meta(b"etc/hosts").unwrap().unwrap();
        if change.contains(SetattrValid::MODE) {
            assert_eq!(fields.mode, Some(0o600));
        } else {
            assert_eq!(fields.mode, Some(0o644));
            assert_eq!((fields.uid, fields.gid), (Some(17), Some(30)));
        }
        ov.sync_meta().unwrap();
        drop(ov);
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
fn lower_combined_setattr_refusals_leave_data_and_metadata_unchanged() {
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
                let (_, meta_bytes, xattr_bytes) = ov.meta.usage_for_test();
                let _ = meta_bytes;
                // mode-only entry is 32 + path + 5; uid adds 4 bytes.
                let cap = MAX_SNAPSHOT_BYTES - xattr_bytes - (32 + 9 + 5);
                ov.meta.set_usage_for_test(
                    ov.meta.usage_for_test().0,
                    cap,
                    xattr_bytes,
                );
            }
            libc::EBADF => ov.meta.inject_commit_error_for_test(libc::EBADF),
            _ => {
                // Fail while setting the temporary file's timestamps.
                valid |= SetattrValid::MTIME;
                attr.st_mtime_nsec = 1_000_000_000;
            }
        }
        let usage = ov.meta.usage_for_test();
        expect_errno(ov.setattr(file.inode, attr, None, valid), failure);
        assert_eq!(ov.meta.usage_for_test(), usage);
        assert!(!ov.inode(file.inode).unwrap().in_upper);
        assert_eq!(std::fs::read(path).unwrap(), before);
        if let Ok(entries) = std::fs::read_dir(vol.join("rootfs-upper/etc")) {
            assert_eq!(entries.count(), 0);
        }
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
        let used = ov.meta.usage_for_test();
        ov.meta
            .set_usage_for_test(MAX_META_ENTRIES as u32, MAX_SNAPSHOT_BYTES, 0);
        let usr = root_lookup(&mut ov, b"usr").unwrap();
        let share = ov.lookup(usr.inode, b"share").unwrap();
        assert!(!vol.join("rootfs-upper/usr").exists());
        if dir {
            ov.rmdir(share.inode, b"empty").unwrap();
        } else {
            ov.unlink(share.inode, b"file").unwrap();
        }
        let after_del = ov.meta.usage_for_test();
        assert_eq!(after_del.0, MAX_META_ENTRIES as u32 - 1);
        assert_eq!(after_del.1, MAX_SNAPSHOT_BYTES - used.1);
        ov.record_override(b"usr/bin/tool", |o| o.mode = Some(0o640))
            .unwrap();
        assert_eq!(ov.meta.usage_for_test().0, MAX_META_ENTRIES as u32);
        // Restore real counters for the single remaining upper record.
        ov.meta.set_usage_for_test(1, 32 + 12 + 5, 0);
        drop(ov);
        let mut ov = Overlay::from_volume_dir(&vol).unwrap();
        assert_eq!(ov.meta.usage_for_test().0, 1);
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
fn full_path_table_rejects_new_names_but_permits_updates_and_reuse() {
    let (vol, mut ov) = fixture();
    let root = ov.root_id;
    let (file, _, _) = ov
        .create(root, b"keep", 0o600, libc::O_WRONLY as u32, 0, 42, 7)
        .unwrap();
    let before = ov.meta.usage_for_test();
    ov.meta
        .set_usage_for_test(MAX_META_ENTRIES as u32, before.1, before.2);
    let len = ov.meta.meta_stat().unwrap().len();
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
    assert!(!ov.has_whiteout(b"", b"usr").unwrap());
    assert_eq!(ov.meta.meta_stat().unwrap().len(), len);
    ov.record_override(b"keep", |o| o.mode = Some(0o640))
        .unwrap();
    ov.unlink(root, b"keep").unwrap();
    ov.create(root, b"new", 0o600, libc::O_WRONLY as u32, 0, 1234, 1234)
        .unwrap();
    assert_eq!(ov.meta.usage_for_test().0, MAX_META_ENTRIES as u32);
    // Restore real counters for the single remaining upper record.
    ov.meta.set_usage_for_test(1, 32 + 3 + 13, 0);
    ov.sync_meta().unwrap();
    drop(ov);
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    let attr = root_lookup(&mut ov, b"new").unwrap().attr;
    assert_eq!(
        (attr.st_uid, attr.st_gid, attr.st_mode & 0o7777),
        (1234, 1234, 0o600)
    );
    assert!(!ov_has(&ov, b"keep"));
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
    let actual = ov.meta.usage_for_test();
    let len = ov.meta.meta_stat().unwrap().len();
    ov.meta.set_usage_for_test(
        actual.0,
        MAX_SNAPSHOT_BYTES - actual.2 - 1,
        actual.2,
    );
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
    assert_eq!(ov.meta.meta_stat().unwrap().len(), len);
    ov.meta.set_usage_for_test(
        actual.0,
        MAX_SNAPSHOT_BYTES - actual.2 - 2,
        actual.2,
    );
    ov.rename(root, b"a", root, b"ab", 0).unwrap();
    let used = ov.meta.usage_for_test();
    assert_eq!(used.1 + used.2, MAX_SNAPSHOT_BYTES);
    let expected = (actual.0, actual.1 + 2, actual.2);
    ov.meta.set_usage_for_test(expected.0, expected.1, expected.2);
    drop(ov);
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(ov.meta.usage_for_test(), expected);
    ov.compact_meta().unwrap();
    drop(ov);
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    let entry = ov_meta_override(&ov, b"ab/file");
    assert_eq!(entry.mode, Some(0o600));
    assert_eq!(entry.xattrs[b"user.k".as_slice()], b"data");
    assert!(entry.xattr_removed.contains(b"user.hidden".as_slice()));
    assert_eq!(ov.meta.usage_for_test(), expected);
    std::fs::remove_dir_all(vol).unwrap();
}

fn ov_meta_override(ov: &Overlay, rel: &[u8]) -> Override {
    ov.meta.get_override(rel).unwrap().unwrap()
}

#[test]
fn upper_xattr_removal_recovers_bytes_list_counts_and_last_path() {
    let (vol, mut ov) = fixture();
    let (e, _, _) = ov
        .create(ov.root_id, b"upper", 0o660, libc::O_RDWR as u32, 0, 0, 0)
        .unwrap();
    let initial = ov.meta.usage_for_test();
    for i in 0..100 {
        let name = format!("user.temporary{i}");
        ov.xattr_set(e.inode, name.as_bytes(), b"value", 0).unwrap();
        ov.xattr_set(e.inode, name.as_bytes(), b"", 0).unwrap();
        ov.xattr_remove(e.inode, name.as_bytes()).unwrap();
        assert_eq!(ov.meta.usage_for_test(), initial);
    }
    ov.sync_meta().unwrap();
    drop(ov);
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(ov.meta.usage_for_test(), initial);
    ov.compact_meta().unwrap();
    assert!(!ov_has(&ov, b"upper"));
    std::fs::remove_dir_all(vol).unwrap();
}

#[test]
fn link_prices_all_fields_and_survives_compaction_reload() {
    let (vol, mut ov) = fixture();
    let root = ov.root_id;
    let (e, _, _) = ov
        .create(root, b"src", 0o600, libc::O_RDWR as u32, 0, 12, 34)
        .unwrap();
    ov.record_xattr_set(b"src", b"user.data", &vec![7; MAX_XATTR_VALUE])
        .unwrap();
    ov.record_xattr_removed(b"src", b"user.masked").unwrap();
    ov.compact_meta().unwrap();
    let initial = ov.meta.usage_for_test();
    let (paths, meta_bytes, xattr_bytes) = initial;
    for bytes in [false, true] {
        if bytes {
            ov.meta.set_usage_for_test(
                paths,
                MAX_SNAPSHOT_BYTES - xattr_bytes - meta_bytes + 1,
                xattr_bytes,
            );
        } else {
            ov.meta.set_usage_for_test(
                paths,
                meta_bytes,
                MAX_XATTR_BYTES as u64 - xattr_bytes + 1,
            );
        }
        assert_eq!(
            ov.link(e.inode, root, b"dst").err().unwrap().raw_os_error(),
            Some(libc::ENOSPC)
        );
        assert!(!vol.join("rootfs-upper/dst").exists());
        ov.meta.set_usage_for_test(paths, meta_bytes, xattr_bytes);
    }
    ov.link(e.inode, root, b"dst").unwrap();
    ov.sync_meta().unwrap();
    let internal_bytes = xattr_entry_bytes(
        HARDLINK_XATTR,
        &encode_hardlink_paths(&[b"dst".to_vec(), b"src".to_vec()]).unwrap(),
    ) as u64;
    for _ in 0..2 {
        let mut ov = Overlay::from_volume_dir(&vol).unwrap();
        let used = ov.meta.usage_for_test();
        assert_eq!(used.0, 2);
        assert_eq!(used.1, 2 * meta_bytes);
        assert_eq!(used.2, 2 * (xattr_bytes + internal_bytes));
        let dst = ov_meta_override(&ov, b"dst");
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
        drop(ov);
    }
    std::fs::remove_dir_all(vol).unwrap();
}

#[test]
fn append_failure_is_sticky_and_previous_permissions_survive() {
    let (vol, mut ov) = fixture();
    ov.record_override(b"etc/hosts", |o| o.mode = Some(0o600))
        .unwrap();
    ov.sync_meta().unwrap();
    ov.meta.inject_commit_error_for_test(libc::EBADF);
    let e = ov
        .record_override(b"etc/hosts", |o| o.mode = Some(0o777))
        .unwrap_err();
    assert_eq!(e.raw_os_error(), Some(libc::EBADF));
    assert_eq!(
        ov.fsyncdir(ov.root_id, false).unwrap_err().raw_os_error(),
        Some(libc::EBADF)
    );
    assert!(ov
        .record_xattr_set(b"etc/hosts", b"user.x", b"lost")
        .is_err());
    drop(ov);
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    assert_eq!(ov_mode(&ov, b"etc/hosts"), Some(0o600));
    assert!(ov.meta.xattr_state(b"etc/hosts", b"user.x").unwrap() == XattrState::Absent);
    std::fs::remove_dir_all(vol).unwrap();
}

#[test]
fn commit_failure_does_not_publish_an_unlogged_create() {
    let (vol, mut ov) = fixture();
    ov.record_override(b"etc/hosts", |o| o.uid = Some(42))
        .unwrap();
    ov.sync_meta().unwrap();
    let original = std::fs::read(vol.join("rootfs-upper/.sandswap-meta")).unwrap();
    ov.meta.inject_commit_error_for_test(libc::EISDIR);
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
        ov.meta.get_meta(b"etc/hosts").unwrap().unwrap().uid,
        Some(42)
    );
    std::fs::remove_dir_all(vol).unwrap();
}

#[test]
fn failed_namespace_operation_rolls_back_metadata_and_sync_errors_propagate() {
    let (vol, mut ov) = fixture();
    ov.record_override(b"etc/hosts", |o| o.mode = Some(0o600))
        .unwrap();
    ov.sync_meta().unwrap();
    let len = ov.meta.meta_stat().unwrap().len();
    let e = ov
        .with_meta(
            |meta| meta.update_meta_fields(b"etc/hosts", |f| f.uid = Some(99)),
            |_| Err::<(), _>(einval()),
        )
        .unwrap_err();
    assert_eq!(e.raw_os_error(), Some(libc::EINVAL));
    assert_eq!(ov.meta.meta_stat().unwrap().len(), len);
    let still = ov.meta.get_meta(b"etc/hosts").unwrap().unwrap();
    assert_eq!((still.mode, still.uid), (Some(0o600), None));
    ov.record_override(b"etc/hosts", |o| o.uid = Some(42))
        .unwrap();
    ov.sync_meta().unwrap();
    ov.meta.inject_commit_error_for_test(libc::EINVAL);
    assert_eq!(
        ov.sync_meta().unwrap_err().raw_os_error(),
        Some(libc::EINVAL)
    );
    assert_eq!(
        ov.fsyncdir(ov.root_id, true).unwrap_err().raw_os_error(),
        Some(libc::EINVAL)
    );
    drop(ov);
    let ov = Overlay::from_volume_dir(&vol).unwrap();
    let entry = ov.meta.get_meta(b"etc/hosts").unwrap().unwrap();
    assert_eq!((entry.mode, entry.uid), (Some(0o600), Some(42)));
    std::fs::remove_dir_all(vol).unwrap();
}

#[test]
fn revoke_and_destroy_persist_only_dirty_metadata() {
    // Clean revoke/destroy must not rewrite the metadata inode.
    for destroy in [false, true] {
        let (vol, mut ov) = fixture();
        let path = vol.join("rootfs-upper/.sandswap-meta");
        let fs = test_router(&vol);
        ov.record_xattr_set(b"etc/hosts", b"user.x0", &vec![9; 65536])
            .unwrap();
        ov.sync_meta().unwrap();
        drop(ov);
        let ov = Overlay::from_volume_dir(&vol).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let id = ov.meta.meta_stat().unwrap().ino();
        assert!(!bytes.is_empty());
        fs.state.lock().unwrap().overlay = Some(ov);
        if destroy {
            fs.destroy();
        } else {
            fs.revoke_agent_state().unwrap();
        }
        assert_eq!(std::fs::metadata(&path).unwrap().ino(), id);
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        std::fs::remove_dir_all(vol).unwrap();
    }
    // Dirty revoke/destroy must persist pending metadata and detach.
    for destroy in [false, true] {
        let (vol, mut ov) = fixture();
        let path = vol.join("rootfs-upper/.sandswap-meta");
        let fs = test_router(&vol);
        ov.record_xattr_set(b"etc/hosts", b"user.x0", &vec![9; 65536])
            .unwrap();
        let before = std::fs::read(&path).unwrap();
        assert!(before.is_empty());
        fs.state.lock().unwrap().overlay = Some(ov);
        if destroy {
            fs.destroy();
        } else {
            fs.revoke_agent_state().unwrap();
        }
        assert!(std::fs::read(&path).unwrap().len() > before.len());
        let mut ov = Overlay::from_volume_dir(&vol).unwrap();
        assert_eq!(
            ov.meta.get_xattr(b"etc/hosts", b"user.x0").unwrap().unwrap(),
            vec![9; 65536]
        );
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
    ov.meta.inject_commit_error_for_test(libc::EINVAL);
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
    assert!(Overlay::from_volume_dir(&vol).is_err());
    std::fs::remove_dir_all(vol).unwrap();
}

#[test]
fn sync_after_background_commit_latches_failure_through_revoke() {
    let (vol, mut ov) = fixture();
    let fs = test_router(&vol);
    let (e, h, _) = ov
        .create(
            ov.root_id,
            b"private",
            0o600,
            libc::O_RDWR as u32,
            0,
            1234,
            1234,
        )
        .unwrap();
    ov.meta.flush_async_for_test().unwrap();
    ov.meta.set_fail_commit_stage_for_test(4);
    fs.state.lock().unwrap().overlay = Some(ov);
    let ctx = Context {
        uid: 0,
        gid: 0,
        pid: 0,
    };
    let handle = OVL_BIT | h.unwrap();
    assert!(fs.fsync(ctx, e.inode, false, handle).is_err());
    fs.state
        .lock()
        .unwrap()
        .overlay
        .as_mut()
        .unwrap()
        .meta
        .set_fail_commit_stage_for_test(0);
    expect_errno(fs.fsync(ctx, e.inode, false, handle), libc::EIO);
    expect_errno(fs.revoke_agent_state(), libc::EIO);
    assert!(Overlay::from_volume_dir(&vol).is_err());
    std::fs::remove_dir_all(vol).unwrap();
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
        ov.meta.inject_commit_error_for_test(libc::EINVAL);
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
        drop(server);
        std::fs::remove_dir_all(vol).unwrap();
    }
    std::fs::remove_dir_all(incoming).unwrap();
}

#[test]
fn stale_preparations_reject_both_replacement_and_in_place_append() {
    let (vol, mut ov) = fixture();
    let fs = test_router(&vol);
    ov.record_override(b"etc/hosts", |o| o.mode = Some(0o600))
        .unwrap();
    ov.sync_meta().unwrap();
    let old = prepared_for_test(&vol);
    ov.compact_meta().unwrap();
    assert_eq!(
        fs.install_overlay(old, &vol).unwrap_err().raw_os_error(),
        Some(libc::ESTALE)
    );
    let old = prepared_for_test(&vol);
    ov.record_override(b"etc/hosts", |o| o.uid = Some(13))
        .unwrap();
    ov.sync_meta().unwrap();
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
            .meta
            .get_meta(b"etc/hosts")
            .unwrap()
            .unwrap()
            .uid,
        Some(13)
    );
    drop(guard);
    std::fs::remove_dir_all(vol).unwrap();
}

#[test]
fn large_metadata_activation_does_not_rewrite_or_compact() {
    let (vol, mut ov) = fixture();
    let entries: Vec<(Vec<u8>, MetaFields)> = (0..45_000u32)
        .map(|i| {
            let mut rel = format!("etc/large-dir-{i:08}/").into_bytes();
            rel.extend(std::iter::repeat(b'x').take(70));
            (
                rel,
                MetaFields {
                    mode: Some(0o600),
                    ..Default::default()
                },
            )
        })
        .collect();
    ov.meta.bulk_load_meta_for_test(entries).unwrap();
    ov.sync_meta().unwrap();
    let path = vol.join("rootfs-upper/.sandswap-meta");
    let before = std::fs::metadata(&path).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    drop(ov);
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    let after = std::fs::metadata(&path).unwrap();
    assert_eq!((after.ino(), after.len()), (before.ino(), before.len()));
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    let (_, _, _, _, writes, _, commits, _) = ov.meta.io_stats();
    assert_eq!((writes, commits), (0, 0));
    assert_eq!(ov.meta.live_record_count(), 45_000);
    let mut last = b"etc/large-dir-00044999/".to_vec();
    last.extend(std::iter::repeat(b'x').take(70));
    assert_eq!(
        ov.meta.get_meta(&last).unwrap().unwrap().mode,
        Some(0o600)
    );
    assert_eq!(
        std::fs::metadata(&path).unwrap().modified().unwrap(),
        before.modified().unwrap()
    );
    std::fs::remove_dir_all(vol).unwrap();
}

fn router_with_overlay(vol: &Path) -> (SandswapFs, PathBuf) {
    let share = tmpdir();
    let cfg = crate::passthrough::Config {
        root_dir: share.to_string_lossy().to_string(),
        ..Default::default()
    };
    let fs = SandswapFs::new(PassthroughFs::new(cfg).unwrap());
    fs.install_overlay(prepared_for_test(vol), vol).unwrap();
    fs.state.lock().unwrap().volume_root = Some(12345);
    fs.volume_root_ino
        .store(12345, std::sync::atomic::Ordering::Release);
    (fs, share)
}

fn expect_xattr_reply(result: io::Result<GetxattrReply>) -> Vec<u8> {
    match result.unwrap() {
        GetxattrReply::Value(v) => v,
        other => panic!("expected xattr value, got {:?}", other),
    }
}

#[test]
fn integration_router_metadata_lifecycle_and_volume_isolation() {
    let (vol1, existing) = fixture();
    drop(existing);
    let ctx = Context {
        uid: 1000,
        gid: 1000,
        pid: 4242,
    };
    let (fs1, share1) = router_with_overlay(&vol1);
    let n_rootfs = Name::parse(b"rootfs\0").unwrap();
    let rootfs = fs1.lookup(ctx, 12345, &n_rootfs, None).unwrap();
    let n_etc = Name::parse(b"etc\0").unwrap();
    let etc = fs1.lookup(ctx, rootfs.inode, &n_etc, None).unwrap();

    // Create a file through the router, set virtual metadata, link it and
    // verify that the hard link shares xattrs but mutates independently.
    let n_probe = Name::parse(b"probe\0").unwrap();
    let (entry, handle, _) = fs1
        .create(
            ctx,
            etc.inode,
            &n_probe,
            0o640,
            false,
            libc::O_RDWR as u32,
            0,
            Extensions::default(),
        )
        .unwrap();
    let handle = handle.expect("overlay create must return a handle");
    let mut attr = entry.attr;
    attr.st_mode = (attr.st_mode & libc::S_IFMT) | 0o600;
    attr.st_uid = 1234;
    let (st, _) = fs1
        .setattr(
            ctx,
            entry.inode,
            attr,
            Some(handle),
            SetattrValid::MODE | SetattrValid::UID,
        )
        .unwrap();
    assert_eq!((st.st_mode & 0o7777, st.st_uid), (0o600, 1234));
    let n_xattr = Name::parse(b"user.integration\0").unwrap();
    let value = vec![0x5Au8; 20_000];
    fs1.setxattr(
        ctx,
        entry.inode,
        &n_xattr,
        &value,
        0,
        SetxattrFlags::empty(),
    )
    .unwrap();
    let n_link = Name::parse(b"probe-link\0").unwrap();
    let link = fs1.link(ctx, entry.inode, etc.inode, &n_link).unwrap();
    let n_link_xattr = Name::parse(b"user.linkonly\0").unwrap();
    fs1.setxattr(
        ctx,
        link.inode,
        &n_link_xattr,
        b"only",
        0,
        SetxattrFlags::empty(),
    )
    .unwrap();
    assert_eq!(
        expect_xattr_reply(fs1.getxattr(ctx, link.inode, &n_xattr, value.len() as u32)),
        value
    );
    assert_eq!(
        expect_xattr_reply(fs1.getxattr(ctx, entry.inode, &n_link_xattr, 8)),
        b"only"
    );
    assert_eq!(
        expect_xattr_reply(fs1.getxattr(ctx, link.inode, &n_link_xattr, 8)),
        b"only"
    );
    let (st, _) = fs1.getattr(ctx, link.inode, None).unwrap();
    assert_eq!((st.st_mode & 0o7777, st.st_uid), (0o600, 1234));

    // Directory create, xattr, rename and child lookup through the router.
    let n_work = Name::parse(b"work\0").unwrap();
    let dir = fs1
        .mkdir(
            ctx,
            etc.inode,
            &n_work,
            0o750,
            0,
            Extensions::default(),
        )
        .unwrap();
    let n_child = Name::parse(b"child\0").unwrap();
    let (child, child_handle, _) = fs1
        .create(
            ctx,
            dir.inode,
            &n_child,
            0o600,
            false,
            libc::O_RDWR as u32,
            0,
            Extensions::default(),
        )
        .unwrap();
    let n_dirx = Name::parse(b"user.dirx\0").unwrap();
    fs1.setxattr(
        ctx,
        child.inode,
        &n_dirx,
        b"dir",
        0,
        SetxattrFlags::empty(),
    )
    .unwrap();
    let child_handle = child_handle.unwrap();
    fs1.fsync(ctx, child.inode, false, child_handle).unwrap();
    fs1.release(
        ctx,
        child.inode,
        libc::O_RDWR as u32,
        child_handle,
        false,
        false,
        None,
    )
    .unwrap();
    let n_work2 = Name::parse(b"work2\0").unwrap();
    fs1.rename(ctx, etc.inode, &n_work, etc.inode, &n_work2, 0)
        .unwrap();
    expect_errno(fs1.lookup(ctx, etc.inode, &n_work, None), libc::ENOENT);
    let moved = fs1.lookup(ctx, etc.inode, &n_work2, None).unwrap();
    let moved_child = fs1.lookup(ctx, moved.inode, &n_child, None).unwrap();
    assert_eq!(
        expect_xattr_reply(fs1.getxattr(ctx, moved_child.inode, &n_dirx, 8)),
        b"dir"
    );

    // A file fsync must persist virtual metadata before release/revoke.
    let mut attr = fs1.getattr(ctx, entry.inode, None).unwrap().0;
    attr.st_mode = (attr.st_mode & libc::S_IFMT) | 0o640;
    fs1.setattr(
        ctx,
        entry.inode,
        attr,
        Some(handle),
        SetattrValid::MODE,
    )
    .unwrap();
    fs1.fsync(ctx, entry.inode, false, handle).unwrap();
    {
        let cold = Overlay::from_volume_dir(&vol1).unwrap();
        let probe = cold.meta.get_meta(b"etc/probe").unwrap().unwrap();
        assert_eq!((probe.mode, probe.uid), (Some(0o640), Some(1234)));
        assert_eq!(
            cold.meta.get_xattr(b"etc/probe", b"user.integration").unwrap(),
            Some(value.clone())
        );
        assert_eq!(
            cold.meta.get_xattr(b"etc/probe-link", b"user.linkonly").unwrap(),
            Some(b"only".to_vec())
        );
    }

    // A mutation after the fsync persists through revoke, then a fresh router
    // activation sees every record (cold re-attach).
    let n_pending = Name::parse(b"user.pending\0").unwrap();
    fs1.setxattr(
        ctx,
        entry.inode,
        &n_pending,
        b"later",
        0,
        SetxattrFlags::empty(),
    )
    .unwrap();
    fs1.release(
        ctx,
        entry.inode,
        libc::O_RDWR as u32,
        handle,
        false,
        false,
        None,
    )
    .unwrap();
    fs1.revoke_agent_state().unwrap();
    drop(fs1);
    assert!(std::fs::metadata(vol1.join("rootfs-upper/.sandswap-meta"))
        .unwrap()
        .len()
        > 0);

    let (fs2, share2) = router_with_overlay(&vol1);
    let rootfs2 = fs2.lookup(ctx, 12345, &n_rootfs, None).unwrap();
    let etc2 = fs2.lookup(ctx, rootfs2.inode, &n_etc, None).unwrap();
    let probe2 = fs2.lookup(ctx, etc2.inode, &n_probe, None).unwrap();
    assert_eq!(
        (probe2.attr.st_mode & 0o7777, probe2.attr.st_uid),
        (0o640, 1234)
    );
    assert_eq!(
        expect_xattr_reply(fs2.getxattr(ctx, probe2.inode, &n_xattr, value.len() as u32)),
        value
    );
    assert_eq!(
        expect_xattr_reply(fs2.getxattr(ctx, probe2.inode, &n_pending, 16)),
        b"later"
    );
    let link2 = fs2.lookup(ctx, etc2.inode, &n_link, None).unwrap();
    assert_eq!(
        expect_xattr_reply(fs2.getxattr(ctx, link2.inode, &n_link_xattr, 8)),
        b"only"
    );
    let moved2 = fs2.lookup(ctx, etc2.inode, &n_work2, None).unwrap();
    let child2 = fs2.lookup(ctx, moved2.inode, &n_child, None).unwrap();
    assert_eq!(
        expect_xattr_reply(fs2.getxattr(ctx, child2.inode, &n_dirx, 8)),
        b"dir"
    );

    // A second SandFS from the same template baseline has its own upper and
    // metadata; nothing from the first volume leaked into it.
    let (vol2, other) = fixture();
    drop(other);
    let (fs3, share3) = router_with_overlay(&vol2);
    let rootfs3 = fs3.lookup(ctx, 12345, &n_rootfs, None).unwrap();
    let etc3 = fs3.lookup(ctx, rootfs3.inode, &n_etc, None).unwrap();
    expect_errno(fs3.lookup(ctx, etc3.inode, &n_probe, None), libc::ENOENT);
    let n_hosts = Name::parse(b"hosts\0").unwrap();
    let hosts = fs3.lookup(ctx, etc3.inode, &n_hosts, None).unwrap();
    assert_eq!(hosts.attr.st_uid, 0);
    fs3.setxattr(
        ctx,
        hosts.inode,
        &n_pending,
        b"other-volume",
        0,
        SetxattrFlags::empty(),
    )
    .unwrap();
    assert_eq!(
        expect_xattr_reply(fs2.getxattr(ctx, probe2.inode, &n_pending, 16)),
        b"later"
    );
    fs3.revoke_agent_state().unwrap();
    fs2.destroy();
    drop(fs2);
    drop(fs3);
    let _ = std::fs::remove_dir_all(share1);
    let _ = std::fs::remove_dir_all(share2);
    let _ = std::fs::remove_dir_all(share3);
    let _ = std::fs::remove_dir_all(vol1);
    let _ = std::fs::remove_dir_all(vol2);
}

#[test]
fn overlay_fsync_releases_state_lock_while_metadata_commit_waits() {
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    let (vol, existing) = fixture();
    drop(existing);
    let (fs, share) = router_with_overlay(&vol);
    let ctx = Context {
        uid: 0,
        gid: 0,
        pid: 1,
    };
    let n_rootfs = Name::parse(b"rootfs\0").unwrap();
    let rootfs = fs.lookup(ctx, 12345, &n_rootfs, None).unwrap();
    let n_etc = Name::parse(b"etc\0").unwrap();
    let etc = fs.lookup(ctx, rootfs.inode, &n_etc, None).unwrap();
    let n_probe = Name::parse(b"lock-probe\0").unwrap();
    let (entry, handle, _) = fs
        .create(
            ctx,
            etc.inode,
            &n_probe,
            0o600,
            false,
            libc::O_RDWR as u32,
            0,
            Extensions::default(),
        )
        .unwrap();
    let handle = handle.unwrap();
    let n_lock = Name::parse(b"user.lock\0").unwrap();
    fs.setxattr(
        ctx,
        entry.inode,
        &n_lock,
        &vec![7u8; 4096],
        0,
        SetxattrFlags::empty(),
    )
    .unwrap();
    cow::set_cow_test_io_delay_us(20_000);
    let fs = Arc::new(fs);
    let other = fs.clone();
    let lock_waiter = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(5));
        let start = Instant::now();
        let guard = other.state.lock().unwrap();
        let elapsed = start.elapsed();
        drop(guard);
        elapsed
    });
    let start = Instant::now();
    fs.fsync(ctx, entry.inode, false, handle).unwrap();
    let fsync_elapsed = start.elapsed();
    cow::set_cow_test_io_delay_us(0);
    let lock_waited = lock_waiter.join().unwrap();
    assert!(
        lock_waited < Duration::from_millis(20),
        "state lock stayed held during metadata sync: waiter waited {:?}, fsync took {:?}",
        lock_waited,
        fsync_elapsed
    );
    assert!(fsync_elapsed >= Duration::from_millis(30));
    fs.release(
        ctx,
        entry.inode,
        libc::O_RDWR as u32,
        handle,
        false,
        false,
        None,
    )
    .unwrap();
    fs.revoke_agent_state().unwrap();
    drop(fs);
    let _ = std::fs::remove_dir_all(share);
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn overlay_fsync_does_not_sync_a_replacement_activation() {
    use std::sync::Arc;
    use std::time::Duration;

    let (vol, existing) = fixture();
    drop(existing);
    let (fs, share) = router_with_overlay(&vol);
    let ctx = Context {
        uid: 0,
        gid: 0,
        pid: 1,
    };
    let n_rootfs = Name::parse(b"rootfs\0").unwrap();
    let rootfs = fs.lookup(ctx, 12345, &n_rootfs, None).unwrap();
    let n_etc = Name::parse(b"etc\0").unwrap();
    let etc = fs.lookup(ctx, rootfs.inode, &n_etc, None).unwrap();
    let n_probe = Name::parse(b"race-probe\0").unwrap();
    let (entry, handle, _) = fs
        .create(
            ctx,
            etc.inode,
            &n_probe,
            0o600,
            false,
            libc::O_RDWR as u32,
            0,
            Extensions::default(),
        )
        .unwrap();
    let handle = handle.unwrap();
    let fs = Arc::new(fs);
    let worker_fs = fs.clone();
    let inode = entry.inode;
    let fsync_thread = std::thread::spawn(move || {
        cow::set_cow_test_io_delay_us(20_000);
        let result = worker_fs.fsync(ctx, inode, false, handle);
        cow::set_cow_test_io_delay_us(0);
        result.err().and_then(|e| e.raw_os_error())
    });
    std::thread::sleep(Duration::from_millis(5));
    fs.revoke_agent_state().unwrap();
    let errno = fsync_thread.join().unwrap();
    assert_eq!(errno, Some(libc::ESTALE));
    drop(fs);
    let _ = std::fs::remove_dir_all(share);
    let _ = std::fs::remove_dir_all(vol);
}

fn set_path_times(path: &Path, atime: i64, mtime: i64, nofollow: bool) {
    let c = CString::new(path.to_str().unwrap()).unwrap();
    let tv = [
        libc::timespec { tv_sec: atime, tv_nsec: 0 },
        libc::timespec { tv_sec: mtime, tv_nsec: 0 },
    ];
    let flags = if nofollow { libc::AT_SYMLINK_NOFOLLOW } else { 0 };
    assert_eq!(unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), tv.as_ptr(), flags) }, 0);
}

fn path_times(path: &Path) -> (i64, i64) {
    let st = std::fs::symlink_metadata(path).unwrap();
    (st.atime(), st.mtime())
}

#[test]
fn lower_time_only_setattr_copies_up_files_dirs_symlinks_and_root() {
    let (vol, mut ov) = fixture();
    let old_atime = 1_000_000_001i64;
    let old_mtime = 1_000_000_000i64;
    set_path_times(&vol.join("rootfs/etc/hosts"), old_atime, old_mtime, false);
    set_path_times(&vol.join("rootfs/etc"), old_atime, old_mtime, false);
    set_path_times(&vol.join("rootfs/bin"), old_atime, old_mtime, true);

    let root = ov.root_id;
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let hosts = lookup(&mut ov, etc.inode, b"hosts").unwrap();
    let bin = root_lookup(&mut ov, b"bin").unwrap();
    assert_eq!((hosts.attr.st_atime, hosts.attr.st_mtime), (old_atime, old_mtime));

    let new_atime = 1_500_000_001i64;
    let new_mtime = 1_500_000_000i64;
    let mut attr = hosts.attr;
    attr.st_atime = new_atime;
    attr.st_mtime = new_mtime;
    let valid = SetattrValid::ATIME | SetattrValid::MTIME;
    let st = ov.setattr(hosts.inode, attr, None, valid).unwrap().0;
    assert_eq!((st.st_atime, st.st_mtime), (new_atime, new_mtime));
    assert_eq!(
        path_times(&vol.join("rootfs-upper/etc/hosts")),
        (new_atime, new_mtime)
    );
    assert_eq!(
        path_times(&vol.join("rootfs/etc/hosts")).1,
        old_mtime
    );

    let mut attr = etc.attr;
    attr.st_atime = new_atime;
    attr.st_mtime = new_mtime;
    let st = ov.setattr(etc.inode, attr, None, valid).unwrap().0;
    assert_eq!((st.st_atime, st.st_mtime), (new_atime, new_mtime));
    assert_eq!(
        path_times(&vol.join("rootfs-upper/etc")),
        (new_atime, new_mtime)
    );

    let mut attr = bin.attr;
    attr.st_atime = new_atime;
    attr.st_mtime = new_mtime;
    let st = ov.setattr(bin.inode, attr, None, valid).unwrap().0;
    assert_eq!((st.st_atime, st.st_mtime), (new_atime, new_mtime));
    assert_eq!(
        path_times(&vol.join("rootfs-upper/bin")),
        (new_atime, new_mtime)
    );
    assert_eq!(ov.readlink(bin.inode).unwrap(), b"usr/bin");

    let mut root_entry = ov.root_entry().unwrap();
    root_entry.attr.st_atime = new_atime;
    root_entry.attr.st_mtime = new_mtime;
    let st = ov
        .setattr(root, root_entry.attr, None, valid)
        .unwrap()
        .0;
    assert_eq!((st.st_atime, st.st_mtime), (new_atime, new_mtime));
    assert_eq!(
        path_times(&vol.join("rootfs-upper")),
        (new_atime, new_mtime)
    );
    ov.sync_meta().unwrap();
    drop(ov);

    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    let root = ov.root_id;
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let hosts = lookup(&mut ov, etc.inode, b"hosts").unwrap();
    let bin = root_lookup(&mut ov, b"bin").unwrap();
    assert_eq!((hosts.attr.st_atime, hosts.attr.st_mtime), (new_atime, new_mtime));
    assert_eq!((etc.attr.st_atime, etc.attr.st_mtime), (new_atime, new_mtime));
    assert_eq!(bin.attr.st_mtime, new_mtime);
    drop(ov);
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn write_intent_and_link_copy_up_preserve_lower_times() {
    let (vol, mut ov) = fixture();
    let old_atime = 1_000_000_003i64;
    let old_mtime = 1_000_000_002i64;
    set_path_times(&vol.join("rootfs/etc/hosts"), old_atime, old_mtime, false);
    set_path_times(&vol.join("rootfs/usr/bin/tool"), old_atime, old_mtime, false);
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let hosts = lookup(&mut ov, etc.inode, b"hosts").unwrap();
    let (h, _) = ov
        .open_file(hosts.inode, libc::O_RDWR as u32)
        .unwrap();
    assert!(h.is_some());
    assert_eq!(
        path_times(&vol.join("rootfs-upper/etc/hosts")),
        (old_atime, old_mtime)
    );
    let (st, _) = ov.getattr(hosts.inode, h).unwrap();
    assert_eq!((st.st_atime, st.st_mtime), (old_atime, old_mtime));

    let usr = root_lookup(&mut ov, b"usr").unwrap();
    let bin = lookup(&mut ov, usr.inode, b"bin").unwrap();
    let tool = lookup(&mut ov, bin.inode, b"tool").unwrap();
    ov.link(tool.inode, etc.inode, b"tool-link").unwrap();
    assert_eq!(
        path_times(&vol.join("rootfs-upper/usr/bin/tool")),
        (old_atime, old_mtime)
    );
    let linked = lookup(&mut ov, etc.inode, b"tool-link").unwrap();
    assert_eq!((linked.attr.st_atime, linked.attr.st_mtime), (old_atime, old_mtime));
    drop(ov);
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn rename_same_hardlink_is_a_noop_and_keeps_metadata_shared() {
    let (vol, mut ov) = fixture();
    let root = ov.root_id;
    let (a, _h, _) = ov
        .create(root, b"a", 0o600, libc::O_RDWR as u32, 0, 12, 34)
        .unwrap();
    ov.link(a.inode, root, b"b").unwrap();
    ov.rename(root, b"a", root, b"b", 0).unwrap();
    assert!(vol.join("rootfs-upper/a").exists());
    assert!(vol.join("rootfs-upper/b").exists());
    let a = lookup(&mut ov, root, b"a").unwrap();
    let _b = lookup(&mut ov, root, b"b").unwrap();
    let mut attr = a.attr;
    attr.st_mode = (attr.st_mode & libc::S_IFMT) | 0o640;
    attr.st_uid = 77;
    ov.setattr(
        a.inode,
        attr,
        None,
        SetattrValid::MODE | SetattrValid::UID,
    )
    .unwrap();
    let b = lookup(&mut ov, root, b"b").unwrap();
    assert_eq!(b.attr.st_mode & 0o7777, 0o640);
    assert_eq!(b.attr.st_uid, 77);
    assert_eq!(
        ov.rename(root, b"a", root, b"b", libc::RENAME_NOREPLACE)
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EEXIST)
    );
    drop(ov);
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn open_file_strips_host_append_noatime_and_direct_flags() {
    let stripped = (libc::O_APPEND | libc::O_NOATIME | libc::O_DIRECT) as u32;
    assert_eq!(
        host_open_flags((libc::O_RDWR as u32) | stripped),
        libc::O_RDWR
    );
    let (vol, mut ov) = fixture();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let hosts = lookup(&mut ov, etc.inode, b"hosts").unwrap();
    let (h, _) = ov
        .open_file(
            hosts.inode,
            (libc::O_RDONLY | libc::O_NOATIME | libc::O_DIRECT) as u32,
        )
        .unwrap();
    let h = h.expect("lower open with stripped host flags must succeed");
    ov.remove_handle(h, hosts.inode).unwrap();

    let root = ov.root_id;
    let (entry, h, _) = ov
        .create(root, b"append-test", 0o600, libc::O_RDWR as u32, 0, 0, 0)
        .unwrap();
    let _ = h;
    {
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(vol.join("rootfs-upper/append-test"))
            .unwrap();
        use std::os::unix::io::AsRawFd;
        assert_eq!(
            unsafe {
                libc::pwrite(
                    f.as_raw_fd(),
                    b"abc".as_ptr() as *const libc::c_void,
                    3,
                    0,
                )
            },
            3
        );
    }
    let (ah, _) = ov
        .open_file(
            entry.inode,
            (libc::O_RDWR | libc::O_APPEND) as u32,
        )
        .unwrap();
    let ah = ah.unwrap();
    let f = match ov.handles.get(&ah).unwrap() {
        OHandle::File { file, .. } => file,
        _ => panic!("file handle"),
    };
    use std::os::unix::io::AsRawFd;
    assert_eq!(
        unsafe {
            libc::pwrite(
                f.as_raw_fd(),
                b"X".as_ptr() as *const libc::c_void,
                1,
                0,
            )
        },
        1
    );
    drop(ov);
    assert_eq!(
        std::fs::read(vol.join("rootfs-upper/append-test")).unwrap(),
        b"Xbc"
    );
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn overlay_tables_and_directory_snapshots_are_capped() {
    {
        let (vol, mut ov) = fixture();
        ov.set_caps_for_test(3, 70000, 524_288, 524_288);
        let _etc = root_lookup(&mut ov, b"etc").unwrap();
        let usr = root_lookup(&mut ov, b"usr").unwrap();
        assert_eq!(
            root_lookup(&mut ov, b"bin").err().unwrap().raw_os_error(),
            Some(libc::EMFILE)
        );
        let usr_rel = ov.inode(usr.inode).unwrap().rel.clone();
        ov.inodes.remove(&usr.inode);
        ov.by_path.remove(&usr_rel);
        assert!(root_lookup(&mut ov, b"bin").is_ok());
        drop(ov);
        let _ = std::fs::remove_dir_all(vol);
    }
    {
        let (vol, mut ov) = fixture();
        ov.set_caps_for_test(65536, 1, 524_288, 524_288);
        let etc = root_lookup(&mut ov, b"etc").unwrap();
        let hosts = lookup(&mut ov, etc.inode, b"hosts").unwrap();
        let (h, _) = ov.open_file(hosts.inode, libc::O_RDONLY as u32).unwrap();
        let h = h.expect("first handle");
        assert_eq!(
            ov.open_file(hosts.inode, libc::O_RDONLY as u32)
                .err()
                .unwrap()
                .raw_os_error(),
            Some(libc::EMFILE)
        );
        ov.remove_handle(h, hosts.inode).unwrap();
        assert!(ov.open_file(hosts.inode, libc::O_RDONLY as u32).unwrap().0.is_some());
        drop(ov);
        let _ = std::fs::remove_dir_all(vol);
    }
    {
        let (vol, mut ov) = fixture();
        ov.set_caps_for_test(65536, 65536, 5, 5);
        let usr = root_lookup(&mut ov, b"usr").unwrap();
        let share = lookup(&mut ov, usr.inode, b"share").unwrap();
        let doc = lookup(&mut ov, share.inode, b"doc").unwrap();
        let base = lookup(&mut ov, doc.inode, b"base-files").unwrap();
        let h1 = ov.opendir(base.inode).unwrap();
        assert_eq!(
            ov.opendir(base.inode).err().unwrap().raw_os_error(),
            Some(libc::ENOMEM)
        );
        ov.remove_handle(h1, base.inode).unwrap();
        assert!(ov.opendir(base.inode).is_ok());
        assert_eq!(
            ov.opendir(usr.inode).err().unwrap().raw_os_error(),
            Some(libc::ENOMEM)
        );
        drop(ov);
        let _ = std::fs::remove_dir_all(vol);
    }
    {
        let (vol, mut ov) = fixture();
        ov.set_caps_for_test(65536, 65536, 2, 100);
        let usr = root_lookup(&mut ov, b"usr").unwrap();
        let share = lookup(&mut ov, usr.inode, b"share").unwrap();
        let doc = lookup(&mut ov, share.inode, b"doc").unwrap();
        let base = lookup(&mut ov, doc.inode, b"base-files").unwrap();
        assert_eq!(
            ov.opendir(base.inode).err().unwrap().raw_os_error(),
            Some(libc::ENOMEM)
        );
        drop(ov);
        let _ = std::fs::remove_dir_all(vol);
    }
}

#[test]
fn getattr_with_handle_reports_the_open_fd_size() {
    let (vol, mut ov) = fixture();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let hosts = lookup(&mut ov, etc.inode, b"hosts").unwrap();
    let (h, _) = ov.open_file(hosts.inode, libc::O_RDWR as u32).unwrap();
    let h = h.unwrap();
    let f = match ov.handles.get(&h).unwrap() {
        OHandle::File { file, .. } => file.try_clone().unwrap(),
        _ => panic!("file handle"),
    };
    use std::os::unix::io::AsRawFd;
    assert_eq!(
        unsafe {
            libc::pwrite(
                f.as_raw_fd(),
                b"0123456789".as_ptr() as *const libc::c_void,
                10,
                0,
            )
        },
        10
    );
    assert_eq!(unsafe { libc::ftruncate(f.as_raw_fd(), 5) }, 0);
    let (st, _) = ov.getattr(hosts.inode, Some(h)).unwrap();
    assert_eq!(st.st_size, 5);
    drop(ov);
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn copy_up_preserves_lower_xattrs_across_rename_and_hardlinks() {
    let (vol, mut ov) = fixture();
    let c = CString::new(vol.join("rootfs/etc/hosts").to_str().unwrap()).unwrap();
    let name = CString::new("user.lower").unwrap();
    assert_eq!(
        unsafe {
            libc::setxattr(
                c.as_ptr(),
                name.as_ptr(),
                b"v".as_ptr() as *const libc::c_void,
                1,
                0,
            )
        },
        0
    );
    let other = CString::new("user.other").unwrap();
    assert_eq!(
        unsafe {
            libc::setxattr(
                c.as_ptr(),
                other.as_ptr(),
                b"o".as_ptr() as *const libc::c_void,
                1,
                0,
            )
        },
        0
    );
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let hosts = lookup(&mut ov, etc.inode, b"hosts").unwrap();
    ov.xattr_set(hosts.inode, b"user.lower", b"guest", 0)
        .unwrap();
    let (h, _) = ov
        .open_file(hosts.inode, libc::O_RDWR as u32)
        .unwrap();
    assert!(h.is_some());
    let GetxattrReply::Value(v) = ov.xattr_get(hosts.inode, b"user.lower", 5).unwrap()
    else {
        panic!("expected lower xattr");
    };
    assert_eq!(v, b"guest");
    let GetxattrReply::Value(v) = ov.xattr_get(hosts.inode, b"user.other", 1).unwrap()
    else {
        panic!("expected copied lower xattr");
    };
    assert_eq!(v, b"o");
    ov.rename(etc.inode, b"hosts", etc.inode, b"hosts2", 0)
        .unwrap();
    let moved = lookup(&mut ov, etc.inode, b"hosts2").unwrap();
    let GetxattrReply::Value(v) = ov.xattr_get(moved.inode, b"user.lower", 5).unwrap()
    else {
        panic!("renamed file lost the virtual xattr");
    };
    assert_eq!(v, b"guest");
    let GetxattrReply::Value(v) = ov.xattr_get(moved.inode, b"user.other", 1).unwrap()
    else {
        panic!("renamed file lost the lower xattr");
    };
    assert_eq!(v, b"o");
    let linked = ov.link(moved.inode, etc.inode, b"hosts3").unwrap();
    let GetxattrReply::Value(v) = ov.xattr_get(linked.inode, b"user.lower", 5).unwrap()
    else {
        panic!("hard link lost the virtual xattr");
    };
    assert_eq!(v, b"guest");
    ov.unlink(etc.inode, b"hosts2").unwrap();
    let GetxattrReply::Value(v) = ov.xattr_get(linked.inode, b"user.lower", 5).unwrap()
    else {
        panic!("remaining link lost the virtual xattr");
    };
    assert_eq!(v, b"guest");
    ov.sync_meta().unwrap();
    drop(ov);
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    let etc = root_lookup(&mut ov, b"etc").unwrap();
    let linked = lookup(&mut ov, etc.inode, b"hosts3").unwrap();
    let GetxattrReply::Value(v) = ov.xattr_get(linked.inode, b"user.lower", 5).unwrap()
    else {
        panic!("virtual xattr did not persist");
    };
    assert_eq!(v, b"guest");
    drop(ov);
    let _ = std::fs::remove_dir_all(vol);
}

#[test]
fn long_directory_paths_work_through_overlay() {
    let (vol, mut ov) = fixture();
    let root = ov.root_id;
    ov.rename(root, b"etc", root, b"etc-moved", 0).unwrap();
    let (fe, _, _) = ov
        .create(root, b"fill", 0o600, libc::O_RDWR as u32, 0, 0, 0)
        .unwrap();
    let big = vec![7u8; 60_000];
    for i in 0..100u32 {
        if ov
            .xattr_set(fe.inode, format!("user.x{i}").as_bytes(), &big, 0)
            .is_err()
        {
            break;
        }
    }
    let mut parent = ov.root_id;
    for i in 0..16 {
        let name = vec![b'a' + (i % 20) as u8; 250];
        let e = ov
            .mkdir(parent, &name, 0o755, 0, 0, 0)
            .unwrap_or_else(|err| panic!("mkdir depth {}: {:?}", i, err));
        parent = e.inode;
    }
    let tail = vec![b'z'; 63];
    let e = ov.mkdir(parent, &tail, 0o755, 0, 0, 0).unwrap();
    let (f, _, _) = ov
        .create(e.inode, b"f1", 0o600, libc::O_WRONLY as u32, 0, 0, 0)
        .unwrap();
    assert!(f.inode & OVL_BIT != 0);
    let xname = {
        let mut n = b"user.".to_vec();
        n.extend(std::iter::repeat(b'n').take(MAX_XATTR_NAME - n.len()));
        n
    };
    ov.xattr_set(f.inode, &xname, b"long", 0).unwrap();
    ov.sync_meta().unwrap();
    drop(ov);
    let mut ov = Overlay::from_volume_dir(&vol).unwrap();
    let mut parent = ov.root_id;
    for i in 0..16 {
        let name = vec![b'a' + (i % 20) as u8; 250];
        parent = lookup(&mut ov, parent, &name).unwrap().inode;
    }
    let dir = lookup(&mut ov, parent, &tail).unwrap();
    let file = lookup(&mut ov, dir.inode, b"f1").unwrap();
    let GetxattrReply::Value(v) = ov.xattr_get(file.inode, &xname, 4).unwrap() else {
        panic!("long-path xattr missing");
    };
    assert_eq!(v, b"long");
    ov.unlink(dir.inode, b"f1").unwrap();
    assert!(lookup(&mut ov, dir.inode, b"f1").is_err());
    drop(ov);
    let _ = std::fs::remove_dir_all(vol);
}
