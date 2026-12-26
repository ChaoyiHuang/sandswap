use super::*;
use std::time::Instant;

fn tmpdir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("sandswap-cow-{}-{}", tag, std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn open_at(dir: &Path) -> CowMetaStore {
    let upper = File::open(dir).unwrap();
    CowMetaStore::open(&upper).unwrap()
}

#[test]
fn compaction_directory_fsync_failure_poisons_the_live_store() {
    let dir = tmpdir("compact-dir-sync");
    let mut store = open_at(&dir);
    store
        .update_meta_fields(b"file", |m| m.mode = Some(0o600))
        .unwrap();
    store.sync_meta().unwrap();
    store.break_directory_sync_for_test();
    assert_eq!(
        store.compact().unwrap_err().raw_os_error(),
        Some(libc::EBADF)
    );
    assert_eq!(
        store.sync_meta().unwrap_err().raw_os_error(),
        Some(libc::EBADF)
    );
    drop(store);
    assert_eq!(
        open_at(&dir).get_meta(b"file").unwrap().unwrap().mode,
        Some(0o600)
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn cow_meta_xattr_roundtrip_reload_and_fail_closed() {
    let dir = tmpdir("roundtrip");
    {
        let mut store = open_at(&dir);
        store
            .update_meta_fields(b"etc/hosts", |f| {
                f.uid = Some(7);
                f.gid = Some(11);
                f.mode = Some(0o640);
            })
            .unwrap();
        store
            .update_xattr(b"etc/hosts", XattrOp::Set(b"user.k".to_vec(), b"value".to_vec()))
            .unwrap();
        let big = vec![9u8; MAX_XATTR_VALUE];
        store
            .update_xattr(b"etc/hosts", XattrOp::Set(b"user.big".to_vec(), big.clone()))
            .unwrap();
        store
            .update_xattr(b"etc/hosts", XattrOp::Mask(b"user.masked".to_vec()))
            .unwrap();
        assert_eq!(store.get_xattr(b"etc/hosts", b"user.k").unwrap(), Some(b"value".to_vec()));
        assert_eq!(store.get_xattr(b"etc/hosts", b"user.big").unwrap(), Some(big));
        assert_eq!(store.xattr_state(b"etc/hosts", b"user.masked").unwrap(), XattrState::Masked);
        let (names, masks) = store.list_xattrs(b"etc/hosts").unwrap();
        assert!(names.contains(&b"user.k".to_vec()));
        assert!(names.contains(&b"user.big".to_vec()));
        assert!(masks.contains(&b"user.masked".to_vec()));
        assert_eq!(store.live_record_count(), 1);
        store.sync_meta();
    }
    {
        let store = open_at(&dir);
        let m = store.get_meta(b"etc/hosts").unwrap().unwrap();
        assert_eq!((m.uid, m.gid, m.mode), (Some(7), Some(11), Some(0o640)));
        let ov = store.get_override(b"etc/hosts").unwrap().unwrap();
        assert_eq!(ov.xattrs.len(), 2);
        assert_eq!(ov.xattr_removed.len(), 1);
    }
    // Reject traversal / internal names before touching metadata.
    {
        let mut store = open_at(&dir);
        for bad in [b"../escape".as_slice(), b"etc/.sandswap-meta", b"etc/.wh.foo"] {
            assert_eq!(
                store.update_meta_fields(bad, |f| f.mode = Some(0o600)).unwrap_err().raw_os_error(),
                Some(libc::EINVAL)
            );
        }
        assert_eq!(
            store
                .update_xattr(b"etc/hosts", XattrOp::Set(b"user.x".to_vec(), vec![0; MAX_XATTR_VALUE + 1]))
                .unwrap_err()
                .raw_os_error(),
            Some(libc::E2BIG)
        );
    }
    // Corrupt a page CRC: lookup of a record on that page must fail closed.
    {
        let store = open_at(&dir);
        let root = store.header.root_meta;
        assert_ne!(root, COW_ROOT_NONE);
        store.hdr_test_corrupt_root();
        drop(store);
        let store = open_at(&dir);
        let err = store.get_meta(b"etc/hosts").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow_scale_and_operation_latency_probe() {
    let dir = tmpdir("perf");
    {
        let mut store = open_at(&dir);
        let entries: Vec<(Vec<u8>, MetaFields)> = (0..50_000u32)
            .map(|i| {
                (
                    format!("etc/dir-{:06}/file-{}", i / 100, i).into_bytes(),
                    MetaFields {
                        uid: Some(1000),
                        gid: Some(1000),
                        mode: Some(0o640),
                        redirect: None,
                    },
                )
            })
            .collect();
        store.bulk_load_meta_for_test(entries).unwrap();
        // One entry with 60 x 64 KiB xattrs (~3.93 MiB).
        store.update_meta_fields(b"hot", |f| f.mode = Some(0o600)).unwrap();
        let big = vec![7u8; MAX_XATTR_VALUE];
        for i in 0..60 {
            store
                .update_xattr(b"hot", XattrOp::Set(format!("user.x{i}").into_bytes(), big.clone()))
                .unwrap();
        }
        store.sync_meta();
    }
    let t_open = Instant::now();
    let mut store = open_at(&dir);
    let open_us = t_open.elapsed().as_nanos() as f64 / 1000.0;
    let t_lookup = Instant::now();
    let _ = store.get_meta(b"etc/dir-000499/file-49999").unwrap().unwrap();
    let first_lookup_us = t_lookup.elapsed().as_nanos() as f64 / 1000.0;
    let t_warm = Instant::now();
    for i in 0..10_000u32 {
        let key = format!("etc/dir-{:06}/file-{}", (i % 50_000) / 100, i % 50_000);
        let _ = store.get_meta(key.as_bytes()).unwrap();
    }
    let warm_ns = t_warm.elapsed().as_nanos() as f64 / 10_000.0;
    let t_chmod = Instant::now();
    for i in 0..100u32 {
        store
            .update_meta_fields(b"hot", |f| f.mode = Some(0o600 + i % 2))
            .unwrap();
    }
    let chmod_us = t_chmod.elapsed().as_nanos() as f64 / 100.0 / 1000.0;
    let t_xget = Instant::now();
    let _ = store.get_xattr(b"hot", b"user.x0").unwrap().unwrap();
    let xget_us = t_xget.elapsed().as_nanos() as f64 / 1000.0;
    let t_xlist = Instant::now();
    let (names, _) = store.list_xattrs(b"hot").unwrap();
    let xlist_us = t_xlist.elapsed().as_nanos() as f64 / 1000.0;
    let t_xset = Instant::now();
    let one = vec![8u8; MAX_XATTR_VALUE];
    store
        .update_xattr(b"hot", XattrOp::Set(b"user.new".to_vec(), one))
        .unwrap();
    let xset_us = t_xset.elapsed().as_nanos() as f64 / 1000.0;
    eprintln!(
        "cow probe: open_us={open_us:.1} first_lookup_us={first_lookup_us:.1} warm_lookup_ns={warm_ns:.0} chmod_us={chmod_us:.1} getxattr64k_us={xget_us:.1} listxattr_names={} list_us={xlist_us:.1} setxattr64k_us={xset_us:.1} pages={} live={} xbytes={}",
        names.len(),
        store.header.next_page,
        store.live_record_count(),
        store.live_xattr_bytes()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow_cached_reads_and_async_guest_updates_avoid_remote_io() {
    let dir = tmpdir("iocache");
    let big = vec![0x5Au8; MAX_XATTR_VALUE];
    {
        let mut store = open_at(&dir);
        store
            .update_meta_fields(b"etc/hosts", |f| {
                f.mode = Some(0o640);
                f.uid = Some(7);
            })
            .unwrap();
        store
            .update_xattr(
                b"etc/hosts",
                XattrOp::Set(b"user.big".to_vec(), big.clone()),
            )
            .unwrap();
        store
            .update_xattr(
                b"etc/hosts",
                XattrOp::Set(b"user.small".to_vec(), b"v".to_vec()),
            )
            .unwrap();
        store.sync_meta();
    }
    let mut store = open_at(&dir);
    let stats = store.io_stats();
    let _ = store.get_meta(b"etc/hosts").unwrap().unwrap();
    let after_first = store.io_stats();
    assert!(after_first.2 > stats.2, "first lookup should reach storage");
    let (c0, _, r0, ..) = store.io_stats();
    for _ in 0..100 {
        assert!(store.get_meta(b"etc/hosts").unwrap().is_some());
    }
    let (c1, _, r1, ..) = store.io_stats();
    assert_eq!(r1, r0, "cached getattr must not read storage");
    assert!(c1 > c0);

    let _ = store.get_meta(b"etc/absent").unwrap();
    let (_, _, r0, ..) = store.io_stats();
    for _ in 0..100 {
        assert!(store.get_meta(b"etc/absent").unwrap().is_none());
    }
    let (_, _, r1, ..) = store.io_stats();
    assert_eq!(r1, r0, "negative cache must not read storage");

    assert_eq!(
        store.get_xattr(b"etc/hosts", b"user.big").unwrap().unwrap(),
        big
    );
    let (_, _, r0, ..) = store.io_stats();
    for _ in 0..100 {
        assert_eq!(
            store.get_xattr(b"etc/hosts", b"user.big").unwrap().unwrap(),
            big
        );
    }
    let (_, _, r1, ..) = store.io_stats();
    assert_eq!(r1, r0, "cached blob read must not read storage");

    let _ = store.list_xattrs(b"etc/hosts").unwrap();
    let (_, _, r0, ..) = store.io_stats();
    for _ in 0..100 {
        let (names, _) = store.list_xattrs(b"etc/hosts").unwrap();
        assert_eq!(names.len(), 2);
    }
    let (_, _, r1, ..) = store.io_stats();
    assert_eq!(r1, r0, "cached listxattr must not read storage");

    let _ = store.get_override(b"etc/hosts").unwrap();
    let (_, _, r0, ..) = store.io_stats();
    for _ in 0..20 {
        assert_eq!(store.get_override(b"etc/hosts").unwrap().unwrap().xattrs.len(), 2);
    }
    let (_, _, r1, ..) = store.io_stats();
    assert_eq!(r1, r0, "cached get_override must not read storage");

    // Guest-path metadata updates below the dirty budget must not write to
    // storage; only the explicit commit/sync flushes the batch.
    let before = store.io_stats();
    for i in 0..200u32 {
        store
            .update_meta_fields(b"etc/hosts", |f| f.mode = Some(0o600 + i % 2))
            .unwrap();
    }
    let after = store.io_stats();
    assert_eq!(
        after.4, before.4,
        "guest mutation path must not perform remote writes"
    );
    store.sync_meta();
    let synced = store.io_stats();
    assert!(synced.4 > before.4, "explicit sync must commit the batch");
    assert!(synced.6 > before.6);
    drop(store);
    let store = open_at(&dir);
    assert_eq!(store.get_meta(b"etc/hosts").unwrap().unwrap().mode, Some(0o601));
    assert_eq!(
        store.get_xattr(b"etc/hosts", b"user.big").unwrap().unwrap(),
        big
    );
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore]
fn cow_distributed_1ms_latency_probe() {
    let dir = tmpdir("dist1ms");
    let entries_n = 523_264u32;
    let hot = b"etc/d0000/f000000";
    let last = b"etc/d0510/f001023";
    let big = vec![0x6Bu8; MAX_XATTR_VALUE];
    {
        let mut store = open_at(&dir);
        let entries: Vec<(Vec<u8>, MetaFields)> = (0..entries_n)
            .map(|i| {
                (
                    format!("etc/d{:04}/f{:06}", i / 1024, i % 1024).into_bytes(),
                    MetaFields {
                        uid: Some(1000),
                        gid: Some(1000),
                        mode: Some(0o644),
                        redirect: None,
                    },
                )
            })
            .collect();
        store.bulk_load_meta_for_test(entries).unwrap();
        store.update_meta_fields(hot, |f| f.mode = Some(0o640)).unwrap();
        for i in 0..63u32 {
            store
                .update_xattr(
                    hot,
                    XattrOp::Set(format!("user.x{}", i).into_bytes(), big.clone()),
                )
                .unwrap();
        }
        store.sync_meta();
    }
    set_cow_test_io_delay_us(1000);
    let t_open = Instant::now();
    let mut store = open_at(&dir);
    let open_ms = t_open.elapsed().as_secs_f64() * 1000.0;
    let (_, _, r_open, _, w_open, _, _, _) = store.io_stats();

    let t = Instant::now();
    assert!(store.get_meta(last).unwrap().is_some());
    let first_cold_ms = t.elapsed().as_secs_f64() * 1000.0;
    let (_, _, r_first, ..) = store.io_stats();
    let t = Instant::now();
    for _ in 0..1000 {
        assert!(store.get_meta(last).unwrap().is_some());
    }
    let cached_getattr_us = t.elapsed().as_secs_f64() * 1e6 / 1000.0;
    let (_, _, r_cached, ..) = store.io_stats();
    assert_eq!(r_cached, r_first, "cached getattr must not touch distributed storage");

    // Hot metadata path warm cache.
    let _ = store.get_meta(hot).unwrap().unwrap();
    let t = Instant::now();
    for _ in 0..10_000 {
        assert!(store.get_meta(hot).unwrap().is_some());
    }
    let hot_getattr_ns = t.elapsed().as_nanos() as f64 / 10_000.0;

    // Cold random leaves, then warm repeats.
    let mut rng = 0x1234_5678_9abc_def0u64;
    let mut keys = Vec::new();
    for _ in 0..20 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let i = (rng % entries_n as u64) as u32;
        keys.push(format!("etc/d{:04}/f{:06}", i / 1024, i % 1024));
    }
    let mut cold_ms = 0.0f64;
    let mut cold_max_ms = 0.0f64;
    let (_, _, r_before_rand, ..) = store.io_stats();
    for key in &keys {
        let t = Instant::now();
        let _ = store.get_meta(key.as_bytes()).unwrap().unwrap();
        let ms = t.elapsed().as_secs_f64() * 1000.0;
        cold_ms += ms;
        if ms > cold_max_ms {
            cold_max_ms = ms;
        }
    }
    let (_, _, r_after_rand, ..) = store.io_stats();
    let t = Instant::now();
    for key in &keys {
        for _ in 0..100 {
            let _ = store.get_meta(key.as_bytes()).unwrap().unwrap();
        }
    }
    let warm_rand_us = t.elapsed().as_secs_f64() * 1e6 / (keys.len() as f64 * 100.0);
    let (_, _, r_warm_rand, ..) = store.io_stats();
    assert_eq!(r_warm_rand, r_after_rand);

    // Guest chmod hot path: no remote I/O inside the operation loop.
    let (_, _, r0, _, w0, _, _, _) = store.io_stats();
    let t = Instant::now();
    for i in 0..1000u32 {
        store
            .update_meta_fields(hot, |f| f.mode = Some(0o640 + i % 2))
            .unwrap();
    }
    let chmod_hot_us = t.elapsed().as_secs_f64() * 1e6 / 1000.0;
    let (_, _, r1, _, w1, _, _, _) = store.io_stats();
    assert_eq!(w1, w0, "guest chmod loop must not perform remote writes");
    assert_eq!(r1, r0, "cached hot chmod must not read remote storage");

    // Random chmod on pre-warmed leaves: still no remote writes.
    for key in &keys {
        let _ = store.get_meta(key.as_bytes()).unwrap().unwrap();
    }
    let (_, _, r0, _, w0, _, _, _) = store.io_stats();
    let t = Instant::now();
    for key in &keys {
        for j in 0..10u32 {
            store
                .update_meta_fields(key.as_bytes(), |f| f.mode = Some(0o600 + j % 2))
                .unwrap();
        }
    }
    let chmod_rand_us = t.elapsed().as_secs_f64() * 1e6 / (keys.len() as f64 * 10.0);
    let (_, _, r1, _, w1, _, _, _) = store.io_stats();
    assert_eq!(w1, w0);
    assert_eq!(r1, r0);

    // Package-install-like burst: create 1000 new paths.
    let (_, _, r0, _, w0, _, _, _) = store.io_stats();
    let t = Instant::now();
    for i in 0..1000u32 {
        let key = format!("pkg/file-{:05}", i);
        store
            .update_meta_fields(key.as_bytes(), |f| f.mode = Some(0o644))
            .unwrap();
    }
    let install_total_ms = t.elapsed().as_secs_f64() * 1000.0;
    let (_, _, r1, _, w1, _, _, _) = store.io_stats();
    assert_eq!(w1, w0, "package-install burst must stay in memory");

    // Cold listxattr/getxattr on the 1 ms link, then cached reads.
    let (_, _, r_list0, ..) = store.io_stats();
    let t = Instant::now();
    let (names, _) = store.list_xattrs(hot).unwrap();
    assert_eq!(names.len(), 63);
    let listxattr_cold_ms = t.elapsed().as_secs_f64() * 1000.0;
    let (_, _, r_list1, ..) = store.io_stats();
    let t = Instant::now();
    let _ = store.list_xattrs(hot).unwrap();
    let listxattr_warm_us = t.elapsed().as_secs_f64() * 1e6;
    let (_, _, r_list2, ..) = store.io_stats();
    assert_eq!(r_list2, r_list1, "cached listxattr must not read remote storage");
    let t = Instant::now();
    let v0 = store.get_xattr(hot, b"user.x0").unwrap().unwrap();
    assert_eq!(v0.len(), MAX_XATTR_VALUE);
    let getxattr64k_cold_ms = t.elapsed().as_secs_f64() * 1000.0;
    let (_, _, r_x0, ..) = store.io_stats();
    let t = Instant::now();
    let _ = store.get_xattr(hot, b"user.x0").unwrap().unwrap();
    let getxattr64k_warm_us = t.elapsed().as_secs_f64() * 1e6;
    let (_, _, r_x1, ..) = store.io_stats();
    assert_eq!(r_x1, r_x0, "cached getxattr must not read remote storage");

    // xattr set 64 KiB: deferred into the same batch, read-back is cached.
    let (_, _, r0, _, w0, _, _, _) = store.io_stats();
    let t = Instant::now();
    let mut newval = big.clone();
    newval[0] = 0xAA;
    store
        .update_xattr(hot, XattrOp::Set(b"user.x0".to_vec(), newval.clone()))
        .unwrap();
    let setxattr64k_us = t.elapsed().as_secs_f64() * 1e6;
    let (_, _, r1, _, w1, _, _, _) = store.io_stats();
    assert_eq!(w1, w0, "xattr set must not perform remote writes inline");
    assert_eq!(r1, r0, "xattr replacement of a cached value must not read remote storage");
    let t = Instant::now();
    assert_eq!(
        store.get_xattr(hot, b"user.x0").unwrap().unwrap(),
        newval
    );
    let getxattr_warm_us = t.elapsed().as_secs_f64() * 1e6;

    // Explicit sync commits the dirty batch in sequential groups.
    let (_, _, _, _, w_before_sync, wb_before_sync, ..) = store.io_stats();
    let t = Instant::now();
    store.sync_meta();
    let sync_ms = t.elapsed().as_secs_f64() * 1000.0;
    let (_, _, _, _, w_after_sync, wb_after_sync, commits, pages) = store.io_stats();
    let sync_write_calls = w_after_sync - w_before_sync;
    let sync_write_bytes = wb_after_sync - wb_before_sync;

    eprintln!(
        "COW_DIST_1MS open_ms={open_ms:.2} first_cold_ms={first_cold_ms:.2} cached_getattr_us={cached_getattr_us:.2} \
hot_getattr_ns={hot_getattr_ns:.0} random_cold_ms_avg={:.2} random_cold_ms_max={cold_max_ms:.2} warm_rand_us={warm_rand_us:.2} \
chmod_hot_us={chmod_hot_us:.2} chmod_rand_us={chmod_rand_us:.2} install1000_ms={install_total_ms:.2} \
listxattr_cold_ms={listxattr_cold_ms:.2} listxattr_warm_us={listxattr_warm_us:.2} \
getxattr64k_cold_ms={getxattr64k_cold_ms:.2} getxattr64k_warm_us={getxattr64k_warm_us:.2} setxattr64k_us={setxattr64k_us:.2} \
sync_ms={sync_ms:.2} sync_write_calls={sync_write_calls} sync_write_bytes={sync_write_bytes} commits={commits} committed_pages={pages} \
open_remote_reads={r_open} first_remote_reads={r_first} cold_random_remote_reads={} list_cold_remote_reads={} cached_remote_reads==first",
        cold_ms / keys.len() as f64,
        r_after_rand - r_before_rand,
        r_list1 - r_list0
    );
    set_cow_test_io_delay_us(0);
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow_durable_drop_churn_reuse_and_compaction() {
    let dir = tmpdir("churn");
    let final_big = vec![0xA5u8; 30_000];
    {
        let mut store = open_at(&dir);
        let entries: Vec<(Vec<u8>, MetaFields)> = (0..4000u32)
            .map(|i| {
                (
                    format!("d{}/f{}", i / 100, i).into_bytes(),
                    MetaFields {
                        uid: Some(1000),
                        gid: Some(1000),
                        mode: Some(0o644),
                        redirect: None,
                    },
                )
            })
            .collect();
        store.bulk_load_meta_for_test(entries).unwrap();
        store
            .update_meta_fields(b"d0/f0", |f| f.mode = Some(0o600))
            .unwrap();
        store
            .update_xattr(
                b"d0/f0",
                XattrOp::Set(b"user.a".to_vec(), vec![1u8; 30_000]),
            )
            .unwrap();
        store
            .update_xattr(
                b"d0/f0",
                XattrOp::Set(b"user.b".to_vec(), vec![2u8; 30_000]),
            )
            .unwrap();
        store.sync_meta();
        let (pages_after_load, _, _) = store.test_page_stats().unwrap();
        for i in 0..600u32 {
            store
                .update_meta_fields(b"d0/f0", |f| f.mode = Some(0o600 + i % 2))
                .unwrap();
            if i % 20 == 0 {
                store
                    .update_xattr(
                        b"d0/f0",
                        XattrOp::Set(
                            b"user.a".to_vec(),
                            vec![(i as u8).wrapping_add(3); 30_000],
                        ),
                    )
                    .unwrap();
            }
        }
        store.sync_meta();
        let (pages_after_churn, _, _) = store.test_page_stats().unwrap();
        assert!(
            pages_after_churn <= pages_after_load + 128,
            "page high-water grew from {} to {}",
            pages_after_load,
            pages_after_churn
        );
        store
            .update_xattr(b"d0/f0", XattrOp::Set(b"user.a".to_vec(), final_big.clone()))
            .unwrap();
        for i in 100..2000u32 {
            let key = format!("d{}/f{}", i / 100, i);
            store.remove_exact(key.as_bytes()).unwrap();
        }
        store.remove_tree(b"d30").unwrap();
        store.sync_meta();
        let (_, alloc_before, _) = store.test_page_stats().unwrap();
        store.compact().unwrap();
        let (_, alloc_after, _) = store.test_page_stats().unwrap();
        assert!(
            alloc_after < alloc_before,
            "compaction did not reclaim pages: before={} after={}",
            alloc_before,
            alloc_after
        );
        // Drop without an explicit sync must still flush cleanly.
    }
    {
        let mut store = open_at(&dir);
        assert_eq!(store.live_record_count(), 2000);
        assert!(store.get_meta(b"d0/f0").unwrap().is_some());
        assert!(store.get_meta(b"d0/f100").unwrap().is_none());
        assert!(store.get_meta(b"d30/f3000").unwrap().is_none());
        assert!(store.get_meta(b"d20/f2000").unwrap().is_some());
        assert_eq!(
            store.get_xattr(b"d0/f0", b"user.a").unwrap().unwrap(),
            final_big
        );
        assert_eq!(
            store.get_xattr(b"d0/f0", b"user.b").unwrap().unwrap(),
            vec![2u8; 30_000]
        );
        store.fail_compaction = true;
        assert!(store.compact().is_err());
        assert!(store.get_meta(b"d0/f0").unwrap().is_some());
        store.fail_compaction = false;
        store.compact().unwrap();
        let (_, alloc_after_compact2, _) = store.test_page_stats().unwrap();
        assert!(alloc_after_compact2 > 0);
    }
    let store = open_at(&dir);
    assert!(store.get_meta(b"d0/f0").unwrap().is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow_prefix_rename_preserves_blobs_and_rejects_conflicts() {
    let dir = tmpdir("rename");
    let big = vec![0x3Cu8; 60_000];
    {
        let mut store = open_at(&dir);
        store.update_meta_fields(b"a", |f| f.mode = Some(0o700)).unwrap();
        store.update_meta_fields(b"a/x", |f| f.uid = Some(42)).unwrap();
        store.update_meta_fields(b"a/sub/y", |f| f.gid = Some(43)).unwrap();
        store.update_meta_fields(b"other", |f| f.mode = Some(0o644)).unwrap();
        store
            .update_xattr(b"a/x", XattrOp::Set(b"user.big".to_vec(), big.clone()))
            .unwrap();
        store
            .update_xattr(b"a/x", XattrOp::Set(b"user.s".to_vec(), b"small".to_vec()))
            .unwrap();
        store.sync_meta();
        let (_, alloc_before, _) = store.test_page_stats().unwrap();
        store.rename_prefix(b"a", b"b").unwrap();
        store.sync_meta();
        let (_, alloc_after, _) = store.test_page_stats().unwrap();
        assert!(
            alloc_after <= alloc_before + 32,
            "rename copied blob pages: before={} after={}",
            alloc_before,
            alloc_after
        );
        assert!(store.get_meta(b"a").unwrap().is_none());
        assert!(store.get_meta(b"a/x").unwrap().is_none());
        assert_eq!(store.get_meta(b"b").unwrap().unwrap().mode, Some(0o700));
        assert_eq!(store.get_meta(b"b/x").unwrap().unwrap().uid, Some(42));
        assert_eq!(store.get_meta(b"b/sub/y").unwrap().unwrap().gid, Some(43));
        assert_eq!(
            store.get_xattr(b"b/x", b"user.big").unwrap().unwrap(),
            big
        );
        assert_eq!(
            store.get_xattr(b"b/x", b"user.s").unwrap().unwrap(),
            b"small".to_vec()
        );
        // Target conflict rejects the whole rename without changing source.
        store.update_meta_fields(b"c/keep", |f| f.mode = Some(0o600)).unwrap();
        store.update_meta_fields(b"c/x", |f| f.mode = Some(0o601)).unwrap();
        assert_eq!(
            store
                .rename_prefix(b"b", b"c")
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EEXIST)
        );
        assert!(store.get_meta(b"b/x").unwrap().is_some());
        assert!(store.get_meta(b"c/keep").unwrap().is_some());
        assert_eq!(store.get_meta(b"c/x").unwrap().unwrap().mode, Some(0o601));
        assert_eq!(
            store.rename_prefix(b"b", b"b/inner").unwrap_err().raw_os_error(),
            Some(libc::EINVAL)
        );
        // Move a child subtree to a sibling under the same parent.
        store.rename_prefix(b"b/sub", b"b/moved").unwrap();
        assert!(store.get_meta(b"b/moved/y").unwrap().is_some());
        assert!(store.get_meta(b"b/sub/y").unwrap().is_none());
        store.compact().unwrap();
    }
    let store = open_at(&dir);
    assert!(store.get_meta(b"b/moved/y").unwrap().is_some());
    assert_eq!(
        store.get_xattr(b"b/x", b"user.big").unwrap().unwrap(),
        big
    );
    assert!(store.get_meta(b"other").unwrap().is_some());
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

fn stats(mut v: Vec<u64>) -> (f64, f64, f64, f64) {
    if v.is_empty() {
        return (0.0, 0.0, 0.0, 0.0);
    }
    v.sort_unstable();
    let n = v.len();
    let avg = v.iter().map(|x| *x as f64).sum::<f64>() / n as f64;
    let med = v[n / 2] as f64;
    let p99 = v[(n * 99 / 100).min(n - 1)] as f64;
    let max = v[n - 1] as f64;
    (avg, med, p99, max)
}

fn rss_kib() -> u64 {
    if let Ok(s) = std::fs::read_to_string("/proc/self/statm") {
        if let Some(pages) = s.split_whitespace().nth(1) {
            if let Ok(n) = pages.parse::<u64>() {
                return n * 4;
            }
        }
    }
    0
}

#[test]
#[ignore]
fn cow_max_spec_benchmark() {
    let dir = tmpdir("maxspec");
    let entries_n = 524_288u32;
    let hot = b"etc/d0000/f000000";
    let big = vec![0x6Bu8; MAX_XATTR_VALUE];
    let t_build = Instant::now();
    {
        let mut store = open_at(&dir);
        let entries: Vec<(Vec<u8>, MetaFields)> = (0..entries_n)
            .map(|i| {
                let d = i / 1024;
                let f = i % 1024;
                (
                    format!("etc/d{:04}/f{:06}", d, f).into_bytes(),
                    MetaFields {
                        uid: Some(1000),
                        gid: Some(1000),
                        mode: Some(0o644),
                        redirect: None,
                    },
                )
            })
            .collect();
        store.bulk_load_meta_for_test(entries).unwrap();
        store.update_meta_fields(hot, |f| f.mode = Some(0o640)).unwrap();
        for i in 0..63u32 {
            store
                .update_xattr(
                    hot,
                    XattrOp::Set(format!("user.x{}", i).into_bytes(), big.clone()),
                )
                .unwrap();
        }
        store.sync_meta();
    }
    let build_ms = t_build.elapsed().as_secs_f64() * 1000.0;
    let rss_before_open = rss_kib();

    let t_open = Instant::now();
    let mut store = open_at(&dir);
    let open_us = t_open.elapsed().as_nanos() as f64 / 1000.0;
    let rss_after_open = rss_kib();

    let last = b"etc/d0511/f001023";
    let t = Instant::now();
    assert!(store.get_meta(last).unwrap().is_some());
    let first_lookup_us = t.elapsed().as_nanos() as f64 / 1000.0;
    let rss_after_first = rss_kib();

    // Warm hot getattr.
    assert!(store.get_meta(hot).unwrap().is_some());
    let mut durs = Vec::with_capacity(10_000);
    for _ in 0..10_000 {
        let t = Instant::now();
        let _ = store.get_meta(hot).unwrap().unwrap();
        durs.push(t.elapsed().as_nanos() as u64);
    }
    let (gavg, gmed, gp99, gmax) = stats(durs);

    // Random getattr across the whole metadata tree.
    let mut rng = 0x9E3779B97F4A7C15u64;
    let mut durs = Vec::with_capacity(10_000);
    for _ in 0..10_000usize {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let i = (rng % entries_n as u64) as u32;
        let key = format!("etc/d{:04}/f{:06}", i / 1024, i % 1024);
        let t = Instant::now();
        let _ = store.get_meta(key.as_bytes()).unwrap().unwrap();
        durs.push(t.elapsed().as_nanos() as u64);
    }
    let (ravg, rmed, rp99, rmax) = stats(durs);
    let rss_after_random = rss_kib();

    // Hot chmod through the 256-op / dirty-page flush threshold.
    let mut durs = Vec::with_capacity(10_000);
    for i in 0..10_000u32 {
        let t = Instant::now();
        store
            .update_meta_fields(hot, |f| f.mode = Some(0o640 + i % 2))
            .unwrap();
        durs.push(t.elapsed().as_nanos() as u64);
    }
    let (cavg, cmed, cp99, cmax) = stats(durs);
    // Random chmod.
    let mut durs = Vec::with_capacity(5_000);
    for _ in 0..5_000 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let i = (rng % entries_n as u64) as u32;
        let key = format!("etc/d{:04}/f{:06}", i / 1024, i % 1024);
        let t = Instant::now();
        store
            .update_meta_fields(key.as_bytes(), |f| f.mode = Some(0o600))
            .unwrap();
        durs.push(t.elapsed().as_nanos() as u64);
    }
    let (rcavg, rcmed, rcp99, rcmax) = stats(durs);

    // xattr_state lookup.
    let mut durs = Vec::with_capacity(10_000);
    for _ in 0..10_000 {
        let t = Instant::now();
        let _ = store.xattr_state(hot, b"user.x0").unwrap();
        durs.push(t.elapsed().as_nanos() as u64);
    }
    let (xsavg, xsmed, xsp99, xsmax) = stats(durs);

    // getxattr 64 KiB targeted: cold (disk + CRC) then cached.
    let t_cold = Instant::now();
    let cold = store.get_xattr(hot, b"user.x0").unwrap().unwrap();
    assert_eq!(cold.len(), MAX_XATTR_VALUE);
    let getxattr_first_us = t_cold.elapsed().as_nanos() as f64 / 1000.0;
    let mut durs = Vec::with_capacity(1_000);
    for _ in 0..1_000 {
        let t = Instant::now();
        let v = store.get_xattr(hot, b"user.x0").unwrap().unwrap();
        assert_eq!(v.len(), MAX_XATTR_VALUE);
        durs.push(t.elapsed().as_nanos() as u64);
    }
    let (xgavg, xgmed, xgp99, xgmax) = stats(durs);

    // listxattr with 63 names.
    let mut durs = Vec::with_capacity(1_000);
    for _ in 0..1_000 {
        let t = Instant::now();
        let (names, _) = store.list_xattrs(hot).unwrap();
        assert_eq!(names.len(), 63);
        durs.push(t.elapsed().as_nanos() as u64);
    }
    let (xlavg, xlmed, xlp99, xlmax) = stats(durs);

    // setxattr 64 KiB replacement.
    let mut durs = Vec::with_capacity(500);
    for i in 0..500u32 {
        let mut v = big.clone();
        v[0] = i as u8;
        let t = Instant::now();
        store
            .update_xattr(hot, XattrOp::Set(b"user.x0".to_vec(), v))
            .unwrap();
        durs.push(t.elapsed().as_nanos() as u64);
    }
    let (xavg, xmed, xp99, xmax) = stats(durs);

    // set/remove small xattr pair.
    let mut durs = Vec::with_capacity(500);
    for i in 0..500u32 {
        let t = Instant::now();
        store
            .update_xattr(
                hot,
                XattrOp::Set(b"user.tmp".to_vec(), vec![i as u8; 128]),
            )
            .unwrap();
        store
            .update_xattr(hot, XattrOp::Forget(b"user.tmp".to_vec()))
            .unwrap();
        durs.push(t.elapsed().as_nanos() as u64);
    }
    let (xmavg, xmmed, xmp99, xmmax) = stats(durs);

    // Full override read (all 63 xattrs): cold then cache-warm.
    let t_cold = Instant::now();
    let cold_ov = store.get_override(hot).unwrap().unwrap();
    assert_eq!(cold_ov.xattrs.len(), 63);
    let get_override_first_us = t_cold.elapsed().as_nanos() as f64 / 1000.0;
    drop(cold_ov);
    let mut durs = Vec::with_capacity(50);
    for idx in 0..50 {
        let t = Instant::now();
        let ov = store.get_override(hot).unwrap().unwrap();
        let ns = t.elapsed().as_nanos() as u64;
        assert_eq!(ov.xattrs.len(), 63);
        let _ = idx;
        durs.push(ns);
    }
    let (oavg, omed, op99, omax) = stats(durs);

    // Subtree rename of 1025 metadata entries with shared blob refs.
    let t = Instant::now();
    store.rename_prefix(b"etc/d0000", b"etc/r0000").unwrap();
    let rename_us = t.elapsed().as_nanos() as f64 / 1000.0;
    // warm one moved path back by moving back
    assert!(store.get_meta(b"etc/r0000/f000001").unwrap().is_some());
    let t = Instant::now();
    store.rename_prefix(b"etc/r0000", b"etc/d0000").unwrap();
    let rename_back_us = t.elapsed().as_nanos() as f64 / 1000.0;

    // Subtree delete of 1024 entries.
    let t = Instant::now();
    store.remove_tree(b"etc/d0511").unwrap();
    let delete_us = t.elapsed().as_nanos() as f64 / 1000.0;
    store.sync_meta();

    // Compaction after churn. The tree is at the metadata cap, so only a
    // small number of fresh paths fit after the subtree delete.
    for i in 0..900u32 {
        let key = format!("etc/churn-{:02}/f{:06}", i % 16, i);
        store
            .update_meta_fields(key.as_bytes(), |f| f.mode = Some(0o600))
            .unwrap();
    }
    for _ in 0..500u32 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let n = (rng % entries_n as u64) as u32;
        let key = format!("etc/d{:04}/f{:06}", n / 1024, n % 1024);
        if key != "etc/d0511/f001023" {
            let _ = store.update_meta_fields(key.as_bytes(), |f| f.mode = Some(0o601));
        }
    }
    for i in 0..500u32 {
        let key = format!("etc/churn-{:02}/f{:06}", i % 16, i);
        store.remove_exact(key.as_bytes()).unwrap();
    }
    store.sync_meta();
    // Cold activation after churn: COW metadata has no replay tail.
    drop(store);
    let t_tail = Instant::now();
    let mut store = open_at(&dir);
    let tail_open_us = t_tail.elapsed().as_nanos() as f64 / 1000.0;
    let t_tail = Instant::now();
    assert!(store.get_meta(b"etc/d0001/f000001").unwrap().is_some());
    let tail_first_lookup_us = t_tail.elapsed().as_nanos() as f64 / 1000.0;
    let (pages_before, alloc_before, len_before) = store.test_page_stats().unwrap();
    let t = Instant::now();
    store.compact().unwrap();
    let compact_us = t.elapsed().as_nanos() as f64 / 1000.0;
    let (pages_after, alloc_after, len_after) = store.test_page_stats().unwrap();
    let rss_end = rss_kib();
    eprintln!(
        "COW_MAX_SPEC build_ms={build_ms:.1} open_us={open_us:.1} first_lookup_us={first_lookup_us:.1} \
get_hot_ns={gavg:.0}/{gmed:.0}/{gp99:.0}/{gmax:.0} get_rand_ns={ravg:.0}/{rmed:.0}/{rp99:.0}/{rmax:.0} \
chmod_hot_ns={cavg:.0}/{cmed:.0}/{cp99:.0}/{cmax:.0} chmod_rand_ns={rcavg:.0}/{rcmed:.0}/{rcp99:.0}/{rcmax:.0} \
xattr_state_ns={xsavg:.0}/{xsmed:.0}/{xsp99:.0}/{xsmax:.0} getxattr64k_first_us={getxattr_first_us:.1} getxattr64k_ns={xgavg:.0}/{xgmed:.0}/{xgp99:.0}/{xgmax:.0} \
listxattr_ns={xlavg:.0}/{xlmed:.0}/{xlp99:.0}/{xlmax:.0} setxattr64k_ns={xavg:.0}/{xmed:.0}/{xp99:.0}/{xmax:.0} \
setremove_ns={xmavg:.0}/{xmmed:.0}/{xmp99:.0}/{xmmax:.0} get_override_first_us={get_override_first_us:.1} get_override_ns={oavg:.0}/{omed:.0}/{op99:.0}/{omax:.0} \
rename1025_us={rename_us:.1} rename_back_us={rename_back_us:.1} delete1024_us={delete_us:.1} compact_us={compact_us:.1} \
tail_open_us={tail_open_us:.1} tail_first_lookup_us={tail_first_lookup_us:.1} \
pages={pages_before}->{pages_after} alloc={alloc_before}->{alloc_after} len={len_before}->{len_after} \
rss_kib={rss_before_open}->{rss_after_open}->{rss_after_first}->{rss_after_random}->{rss_end} \
cache_pages={} dirty_pages={}",
        store.cache.borrow().pages.len(),
        store.dirty.borrow().len(),
    );
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow_background_commit_allows_inflight_mutation_and_persists() {
    let dir = tmpdir("bgcommit");
    let big = vec![0x21u8; 50_000];
    {
        let mut store = open_at(&dir);
        store
            .update_meta_fields(b"etc/hot", |f| f.mode = Some(0o600))
            .unwrap();
        store
            .update_xattr(
                b"etc/hot",
                XattrOp::Set(b"user.big".to_vec(), big.clone()),
            )
            .unwrap();
        for i in 0..100u32 {
            store
                .update_meta_fields(b"etc/hot", |f| f.mode = Some(0o600 + i % 2))
                .unwrap();
        }
        store.enqueue_job(false).unwrap();
        assert!(store.inflight.is_some());
        // Mutate the same paths while the background writer is still
        // committing the first snapshot.
        for i in 0..100u32 {
            store
                .update_meta_fields(b"etc/hot", |f| f.mode = Some(0o640 + i % 2))
                .unwrap();
        }
        let mut big2 = big.clone();
        big2[0] = 0x99;
        store
            .update_xattr(
                b"etc/hot",
                XattrOp::Set(b"user.big".to_vec(), big2),
            )
            .unwrap();
        store.sync_meta();
    }
    let mut store = open_at(&dir);
    assert_eq!(store.get_meta(b"etc/hot").unwrap().unwrap().mode, Some(0o641));
    let mut expected = big;
    expected[0] = 0x99;
    assert_eq!(
        store.get_xattr(b"etc/hot", b"user.big").unwrap().unwrap(),
        expected
    );
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow_batch_rename_and_delete_handle_root_splits_and_boundaries() {
    let dir = tmpdir("batchtree");
    let big = vec![0x77u8; 40_000];
    {
        let mut store = open_at(&dir);
        let entries: Vec<(Vec<u8>, MetaFields)> = (0..20_000u32)
            .map(|i| {
                (
                    format!("d{:02}/f{:05}", i / 100, i % 100).into_bytes(),
                    MetaFields {
                        uid: Some(7),
                        gid: Some(8),
                        mode: Some(0o600),
                        redirect: None,
                    },
                )
            })
            .collect();
        store.bulk_load_meta_for_test(entries).unwrap();
        for i in 0..5u32 {
            store
                .update_xattr(
                    format!("d05/f{:05}", i).as_bytes(),
                    XattrOp::Set(format!("user.big{}", i).into_bytes(), big.clone()),
                )
                .unwrap();
        }
        store.sync_meta();
        // Rename into a longer path (root/leaf splits) and then to a
        // prefix sorting before every existing key (root first-key fixup).
        store.rename_prefix(b"d05", b"moved/deep/05").unwrap();
        for i in 0..100u32 {
            let old = format!("d05/f{:05}", i);
            let new = format!("moved/deep/05/f{:05}", i);
            assert!(store.get_meta(old.as_bytes()).unwrap().is_none());
            let m = store.get_meta(new.as_bytes()).unwrap().unwrap();
            assert_eq!((m.uid, m.gid, m.mode), (Some(7), Some(8), Some(0o600)));
        }
        for i in 0..5u32 {
            assert_eq!(
                store
                    .get_xattr(
                        format!("moved/deep/05/f{:05}", i).as_bytes(),
                        format!("user.big{}", i).as_bytes()
                    )
                    .unwrap()
                    .unwrap(),
                big
            );
        }
        store.rename_prefix(b"moved/deep/05", b"a05").unwrap();
        assert!(store.get_meta(b"a05/f00000").unwrap().is_some());
        assert!(store.get_meta(b"d00/f00000").unwrap().is_some());
        assert!(store.get_meta(b"d19/f00099").unwrap().is_some());
        assert_eq!(store.live_record_count(), 20_000);
        store.sync_meta();
    }
    {
        let mut store = open_at(&dir);
        assert!(store.get_meta(b"a05/f00099").unwrap().is_some());
        assert!(store.get_meta(b"moved/deep/05/f00000").unwrap().is_none());
        let before_live = store.live_record_count();
        let before_xb = store.live_xattr_bytes();
        store.remove_tree(b"a05").unwrap();
        assert_eq!(store.live_record_count(), before_live - 100);
        assert!(store.live_xattr_bytes() < before_xb);
        assert!(store.get_meta(b"a05/f00000").unwrap().is_none());
        assert_eq!(
            store
                .get_xattr(b"a05/f00000", b"user.big0")
                .unwrap(),
            None
        );
        // Other subtrees remain intact.
        assert!(store.get_meta(b"d00/f00000").unwrap().is_some());
        assert!(store.get_meta(b"d19/f00099").unwrap().is_some());
        store.remove_tree(b"d00").unwrap();
        store.remove_tree(b"d19").unwrap();
        store.compact().unwrap();
    }
    let store = open_at(&dir);
    assert_eq!(store.live_record_count(), 20_000 - 300);
    assert!(store.get_meta(b"d10/f00000").unwrap().is_some());
    assert!(store.get_meta(b"d00/f00000").unwrap().is_none());
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow_meta_overflow_path_and_redirect_roundtrip_and_reclaim() {
    let dir = tmpdir("metaoverflow");
    let rel = {
        let mut rel = b"deep/target/".to_vec();
        rel.extend(std::iter::repeat(b'x').take(MAX_PATH_LEN - rel.len()));
        rel
    };
    let redirect = vec![b'd'; MAX_PATH_LEN];
    {
        let mut store = open_at(&dir);
        store
            .update_meta_fields(&rel, |f| {
                f.mode = Some(0o640);
                f.redirect = Some(redirect.clone());
            })
            .unwrap();
        let m = store.get_meta(&rel).unwrap().unwrap();
        assert_eq!(m.mode, Some(0o640));
        assert_eq!(m.redirect.as_deref(), Some(redirect.as_slice()));
        store.sync_meta();
    }
    {
        let mut store = open_at(&dir);
        let m = store.get_meta(&rel).unwrap().unwrap();
        assert_eq!(m.redirect.as_deref(), Some(redirect.as_slice()));
        store
            .update_meta_fields(&rel, |f| {
                f.redirect = Some(b"short".to_vec());
            })
            .unwrap();
        assert_eq!(
            store.get_meta(&rel).unwrap().unwrap().redirect.as_deref(),
            Some(b"short".as_slice())
        );
        store.compact().unwrap();
        store.sync_meta();
    }
    let mut store = open_at(&dir);
    assert_eq!(
        store.get_meta(&rel).unwrap().unwrap().redirect.as_deref(),
        Some(b"short".as_slice())
    );
    store.remove_exact(&rel).unwrap();
    assert!(store.get_meta(&rel).unwrap().is_none());
    store.compact().unwrap();
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow_crc32c_hardware_matches_software_vector() {
    let data: Vec<u8> = (0..10_000u32).map(|i| (i.wrapping_mul(31) & 0xff) as u8).collect();
    let sw = !cow_crc32_update_sw(0xFFFF_FFFF, &data);
    assert_eq!(cow_crc32(&data), sw);
    assert_eq!(cow_crc32(b"123456789"), 0xE306_9283);
    assert_eq!(!cow_crc32_update_sw(0xFFFF_FFFF, b"123456789"), 0xE306_9283);
}

#[test]
fn cow_snapshot_byte_cap_is_enforced_without_partial_writes() {
    let dir = tmpdir("snapcap");
    let mut store = open_at(&dir);
    store
        .update_meta_fields(b"etc/a", |f| f.mode = Some(0o600))
        .unwrap();
    store.sync_meta();
    let before_meta = store.header.meta_bytes;
    let before_live = store.live_record_count();
    store.header.meta_bytes = MAX_SNAPSHOT_BYTES as u64 - 4;
    assert_eq!(
        store
            .update_meta_fields(b"etc/b", |f| f.mode = Some(0o600))
            .unwrap_err()
            .raw_os_error(),
        Some(libc::ENOSPC)
    );
    assert!(store.get_meta(b"etc/b").unwrap().is_none());
    assert_eq!(store.live_record_count(), before_live);
    assert_eq!(
        store
            .update_xattr(
                b"etc/c",
                XattrOp::Set(b"user.k".to_vec(), b"v".to_vec())
            )
            .unwrap_err()
            .raw_os_error(),
        Some(libc::ENOSPC)
    );
    assert!(store.get_meta(b"etc/c").unwrap().is_none());
    store.header.meta_bytes = before_meta;
    store
        .update_meta_fields(b"etc/b", |f| f.mode = Some(0o600))
        .unwrap();
    store.sync_meta();
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow_quota_failure_has_no_partial_meta_entry() {
    let dir = tmpdir("quota");
    let mut store = open_at(&dir);
    let huge = vec![0u8; MAX_XATTR_VALUE + 1];
    assert_eq!(
        store
            .update_xattr(b"etc/new", XattrOp::Set(b"user.big".to_vec(), huge))
            .unwrap_err()
            .raw_os_error(),
        Some(libc::E2BIG)
    );
    assert!(store.get_meta(b"etc/new").unwrap().is_none());
    assert_eq!(store.live_record_count(), 0);
    // Quota failure (aggregate xattr bytes) must not create the path either.
    let value = vec![0u8; MAX_XATTR_VALUE];
    let max_per_value = MAX_XATTR_VALUE;
    assert!(max_per_value > 0);
    let mut created = 0u64;
    let mut i = 0u32;
    loop {
        match store.update_xattr(
            b"etc/quota",
            XattrOp::Set(format!("user.{i}").into_bytes(), value.clone()),
        ) {
            Ok(()) => {
                created += 1;
                i += 1;
                if i > 16 {
                    break;
                }
            }
            Err(e) => {
                assert_eq!(e.raw_os_error(), Some(libc::ENOSPC));
                break;
            }
        }
    }
    assert!(created >= 1);
    assert!(store.get_meta(b"etc/quota").unwrap().is_some());
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow_transaction_rollback_restores_tree_bitmap_and_shared_refs() {
    let dir = tmpdir("txrollback");
    let big_a = vec![0x11u8; 40_000];
    let big_b = vec![0x22u8; 50_000];
    let mut store = open_at(&dir);
    store
        .update_meta_fields(b"keep", |f| {
            f.uid = Some(7);
            f.mode = Some(0o600);
        })
        .unwrap();
    store
        .update_xattr(
            b"keep",
            XattrOp::Set(b"user.a".to_vec(), big_a.clone()),
        )
        .unwrap();
    store
        .update_xattr(b"other", XattrOp::Set(b"user.k".to_vec(), b"v".to_vec()))
        .unwrap();
    store
        .update_meta_fields(b"other", |f| f.mode = Some(0o640))
        .unwrap();
    store.sync_meta().unwrap();
    let path = dir.join(".sandswap-meta");
    let bytes_before = std::fs::read(&path).unwrap();
    let usage_before = store.usage_for_test();
    let writes_before = store.io_stats().4;
    assert!(big_a.len() > 0 && big_b.len() > 0);

    store.begin_tx().unwrap();
    store
        .update_meta_fields(b"keep", |f| f.mode = Some(0o640))
        .unwrap();
    store
        .update_xattr(
            b"keep",
            XattrOp::Set(b"user.a".to_vec(), big_b.clone()),
        )
        .unwrap();
    store
        .update_xattr(
            b"keep",
            XattrOp::Set(b"user.new".to_vec(), vec![3; 20_000]),
        )
        .unwrap();
    store.copy_override_entry(b"keep", b"hard").unwrap();
    store.rename_prefix(b"other", b"moved/other").unwrap();
    store
        .update_xattr(
            b"moved/other",
            XattrOp::Mask(b"user.lower".to_vec()),
        )
        .unwrap();
    store.remove_tree(b"moved/other").unwrap();
    store
        .update_meta_fields(b"newpath", |f| f.mode = Some(0o644))
        .unwrap();
    // The staged transaction has not committed any remote write.
    assert_eq!(store.io_stats().4, writes_before);
    assert_eq!(std::fs::read(&path).unwrap(), bytes_before);
    store.rollback_tx();

    assert_eq!(store.usage_for_test(), usage_before);
    assert_eq!(store.io_stats().4, writes_before);
    assert_eq!(std::fs::read(&path).unwrap(), bytes_before);
    let keep = store.get_meta(b"keep").unwrap().unwrap();
    assert_eq!((keep.uid, keep.mode), (Some(7), Some(0o600)));
    assert_eq!(
        store.get_xattr(b"keep", b"user.a").unwrap().unwrap(),
        big_a
    );
    assert_eq!(store.get_xattr(b"keep", b"user.new").unwrap(), None);
    assert!(store.get_meta(b"hard").unwrap().is_none());
    assert!(store.get_meta(b"newpath").unwrap().is_none());
    assert!(store.get_meta(b"other").unwrap().is_some());
    assert!(store.get_meta(b"moved/other").unwrap().is_none());
    assert_eq!(
        store.get_xattr(b"other", b"user.k").unwrap().unwrap(),
        b"v"
    );

    // Retry with a committed transaction and verify persistence.
    store.begin_tx().unwrap();
    store
        .update_meta_fields(b"keep", |f| f.mode = Some(0o640))
        .unwrap();
    store
        .update_xattr(
            b"keep",
            XattrOp::Set(b"user.committed".to_vec(), b"ok".to_vec()),
        )
        .unwrap();
    store.commit_tx().unwrap();
    store.sync_meta().unwrap();
    drop(store);
    let mut store = open_at(&dir);
    let keep = store.get_meta(b"keep").unwrap().unwrap();
    assert_eq!(keep.mode, Some(0o640));
    assert_eq!(
        store.get_xattr(b"keep", b"user.a").unwrap().unwrap(),
        big_a
    );
    assert_eq!(
        store.get_xattr(b"keep", b"user.committed").unwrap().unwrap(),
        b"ok"
    );
    assert!(store.get_meta(b"hard").unwrap().is_none());
    assert!(store.get_meta(b"other").unwrap().is_some());
    store.compact().unwrap();
    drop(store);
    let store = open_at(&dir);
    assert_eq!(store.get_meta(b"keep").unwrap().unwrap().mode, Some(0o640));
    assert_eq!(
        store.get_xattr(b"keep", b"user.committed").unwrap().unwrap(),
        b"ok"
    );
    assert!(store.get_meta(b"other").unwrap().is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow_transaction_rolls_back_in_place_leaf_updates() {
    let dir = tmpdir("inplaceundo");
    let mut store = open_at(&dir);
    store
        .update_meta_fields(b"p", |f| f.mode = Some(0o600))
        .unwrap();
    store
        .update_xattr(
            b"p",
            XattrOp::Set(b"user.x".to_vec(), b"old".to_vec()),
        )
        .unwrap();
    store.begin_tx().unwrap();
    for i in 0..10u32 {
        store
            .update_meta_fields(b"p", |f| f.mode = Some(0o640 + i % 2))
            .unwrap();
        store
            .update_xattr(
                b"p",
                XattrOp::Set(b"user.x".to_vec(), vec![i as u8; 10]),
            )
            .unwrap();
    }
    store.rollback_tx();
    assert_eq!(
        store.get_meta(b"p").unwrap().unwrap().mode,
        Some(0o600)
    );
    assert_eq!(
        store.get_xattr(b"p", b"user.x").unwrap().unwrap(),
        b"old"
    );
    store.verify_accounting().unwrap();
    store.check_tree_invariants(CowTree::Meta).unwrap();
    store.check_tree_invariants(CowTree::Xattr).unwrap();
    store
        .update_meta_fields(b"p", |f| f.mode = Some(0o644))
        .unwrap();
    store.sync_meta().unwrap();
    drop(store);
    let store = open_at(&dir);
    assert_eq!(
        store.get_meta(b"p").unwrap().unwrap().mode,
        Some(0o644)
    );
    assert_eq!(
        store.get_xattr(b"p", b"user.x").unwrap().unwrap(),
        b"old"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow_commit_run_chunking_and_worker_sync_roundtrip() {
    let dir = tmpdir("chunk");
    let entries_n = 140_000u32;
    {
        let mut store = open_at(&dir);
        let entries: Vec<(Vec<u8>, MetaFields)> = (0..entries_n)
            .map(|i| {
                (
                    format!("d{:04}/f{:06}", i / 1000, i % 1000).into_bytes(),
                    MetaFields {
                        uid: Some(7),
                        gid: Some(8),
                        mode: Some(0o600),
                        redirect: None,
                    },
                )
            })
            .collect();
        store.bulk_load_meta_for_test(entries).unwrap();
        assert!(
            store.dirty.borrow().len() * COW_PAGE_SIZE > COW_COMMIT_RUN_BYTES,
            "fixture must span more than one commit run"
        );
        store.sync_meta().unwrap();
    }
    let mut store = open_at(&dir);
    assert_eq!(store.live_record_count(), entries_n as usize);
    store.check_tree_invariants(CowTree::Meta).unwrap();
    store.verify_accounting().unwrap();
    assert_eq!(
        store.get_meta(b"d0000/f000000").unwrap().unwrap().mode,
        Some(0o600)
    );
    assert_eq!(
        store.get_meta(b"d0139/f000999").unwrap().unwrap().uid,
        Some(7)
    );

    // Background async commit followed by the lock-free sync protocol:
    // wait for the in-flight job, then fsync the metadata fd once.
    store
        .update_meta_fields(b"d0000/f000000", |f| f.mode = Some(0o640))
        .unwrap();
    let target = store.sync_target();
    store.enqueue_job(false).unwrap();
    loop {
        match store.prepare_sync(target).unwrap() {
            CowSyncStep::Wait { completion, seq } => {
                completion.wait_seq(seq);
            }
            CowSyncStep::Done => break,
        }
    }
    assert!(!store.has_pending_work());
    drop(store);
    let store = open_at(&dir);
    assert_eq!(
        store.get_meta(b"d0000/f000000").unwrap().unwrap().mode,
        Some(0o640)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

impl CowMetaStore {
    fn test_inflight_clean(&self) -> bool {
        self.inflight.is_none()
            && self.inflight_pages.is_empty()
            && self.inflight_blob_raw.is_empty()
            && self.inflight_ids.is_empty()
            && self.inflight_free.is_empty()
    }

    fn check_tree_invariants(&self, tree: CowTree) -> io::Result<()> {
        fn walk(
            store: &CowMetaStore,
            id: u32,
            tree: CowTree,
            seen: &mut CowSet<u32>,
        ) -> io::Result<(Vec<u8>, Vec<u8>)> {
            if id == COW_ROOT_NONE || id >= store.header.next_page {
                return Err(invalid_meta("COW tree page out of range"));
            }
            if !seen.insert(id) {
                return Err(invalid_meta("COW tree page reused or cyclic"));
            }
            let page = store.read_page(id)?;
            match &*page {
                CowPage::Leaf {
                    tree: pt,
                    entries,
                } => {
                    if *pt != tree {
                        return Err(invalid_meta("COW tree kind mismatch"));
                    }
                    if entries.is_empty() {
                        return Err(invalid_meta("empty COW leaf"));
                    }
                    for pair in entries.windows(2) {
                        if pair[0].0 >= pair[1].0 {
                            return Err(invalid_meta("COW leaf keys not sorted"));
                        }
                    }
                    for (key, value) in entries {
                        if key.len() > MAX_PATH_LEN + MAX_XATTR_NAME + 1 {
                            return Err(invalid_meta("COW leaf key too long"));
                        }
                        if tree == CowTree::Meta {
                            if !valid_meta_path(key) {
                                return Err(invalid_meta("invalid COW metadata path"));
                            }
                            let raw = store.decode_meta_leaf_value(value)?;
                            decode_override_meta(&raw)?;
                        } else {
                            let Some(nul) = key.iter().position(|b| *b == 0) else {
                                return Err(invalid_meta("COW xattr key missing separator"));
                            };
                            if !valid_meta_path(&key[..nul])
                                || !valid_meta_xattr_name(&key[nul + 1..])
                            {
                                return Err(invalid_meta("invalid COW xattr key"));
                            }
                            let val = CowXattrVal::decode(value)?;
                            if let CowXattrVal::Blob { len, first, .. } = val {
                                if len as usize > MAX_XATTR_VALUE
                                    || first >= store.header.next_page
                                {
                                    return Err(invalid_meta("invalid COW blob reference"));
                                }
                            }
                        }
                    }
                    Ok((
                        entries[0].0.clone(),
                        entries[entries.len() - 1].0.clone(),
                    ))
                }
                CowPage::Internal {
                    tree: pt,
                    children,
                } => {
                    if *pt != tree {
                        return Err(invalid_meta("COW tree kind mismatch"));
                    }
                    if children.len() < 2 {
                        return Err(invalid_meta("COW internal node has one child"));
                    }
                    let mut prev_last: Option<Vec<u8>> = None;
                    let mut first = None;
                    let mut last = None;
                    for (separator, child) in children {
                        let (child_first, child_last) =
                            walk(store, *child, tree, seen)?;
                        if separator.as_slice() != child_first.as_slice() {
                            return Err(invalid_meta("COW internal separator mismatch"));
                        }
                        if let Some(prev) = &prev_last {
                            if prev.as_slice() >= child_first.as_slice() {
                                return Err(invalid_meta("COW child ranges overlap"));
                            }
                        }
                        if first.is_none() {
                            first = Some(child_first);
                        }
                        prev_last = Some(child_last.clone());
                        last = Some(child_last);
                    }
                    Ok((first.unwrap(), last.unwrap()))
                }
            }
        }
        let root = self.root_id(tree);
        if root == COW_ROOT_NONE {
            return Ok(());
        }
        let mut seen = CowSet::default();
        let _ = walk(self, root, tree, &mut seen)?;
        Ok(())
    }

    fn verify_accounting(&self) -> io::Result<()> {
        let meta = self.collect_all_owned_current(CowTree::Meta)?;
        let xattr = self.collect_all_owned_current(CowTree::Xattr)?;
        let mut meta_paths = CowSet::default();
        let mut meta_bytes = 0u64;
        for (key, encoded) in &meta {
            if !valid_meta_path(key) {
                return Err(invalid_meta("invalid COW metadata path"));
            }
            meta_paths.insert(key.clone());
            let logical = self.decode_meta_leaf_value(encoded)?;
            decode_override_meta(&logical)?;
            meta_bytes = meta_bytes
                .checked_add(cow_meta_entry_bytes(key, &logical))
                .ok_or_else(|| invalid_meta("COW metadata accounting overflow"))?;
        }
        let mut xattr_bytes = 0u64;
        for (key, raw) in &xattr {
            let Some(nul) = key.iter().position(|b| *b == 0) else {
                return Err(invalid_meta("COW xattr key missing separator"));
            };
            let path = &key[..nul];
            let name = &key[nul + 1..];
            if !meta_paths.contains(path) {
                return Err(invalid_meta("COW xattr references a missing path"));
            }
            if !valid_meta_path(path) || !valid_meta_xattr_name(name) {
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
        if self.header.live_paths as usize != meta.len()
            || self.header.meta_bytes != meta_bytes
            || self.header.xattr_bytes != xattr_bytes
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "COW metadata accounting mismatch: paths {}/{} meta {}/{} xattr {}/{}",
                    self.header.live_paths,
                    meta.len(),
                    self.header.meta_bytes,
                    meta_bytes,
                    self.header.xattr_bytes,
                    xattr_bytes
                ),
            ));
        }
        Ok(())
    }

    fn test_reachable_pages(&self) -> io::Result<CowSet<u32>> {
        let mut pages = CowSet::default();
        for tree in [CowTree::Meta, CowTree::Xattr] {
            let root = self.root_id(tree);
            if root == COW_ROOT_NONE {
                continue;
            }
            let mut stack = vec![root];
            let mut seen = CowSet::default();
            while let Some(id) = stack.pop() {
                if id >= self.header.next_page || !seen.insert(id) || !pages.insert(id) {
                    return Err(invalid_meta("COW tree page reused or out of range"));
                }
                let page = self.read_page(id)?;
                match &*page {
                    CowPage::Leaf { tree: pt, .. } | CowPage::Internal { tree: pt, .. } => {
                        if *pt != tree {
                            return Err(invalid_meta("COW tree kind mismatch"));
                        }
                    }
                }
                if let CowPage::Internal { children, .. } = &*page {
                    for (_, child) in children {
                        stack.push(*child);
                    }
                }
            }
        }
        let mut tree_pages = pages.clone();
        let mut blob_seen: CowMap<u32, (u32, bool)> = CowMap::default();
        for (_, raw) in self.collect_all_owned_current(CowTree::Xattr)? {
            if let CowXattrVal::Blob {
                first,
                len,
                contiguous,
                ..
            } = CowXattrVal::decode(&raw)?
            {
                if let Some(prev) = blob_seen.get(&first) {
                    if *prev != (len, contiguous) {
                        return Err(invalid_meta("COW blob extent reused with different shape"));
                    }
                    continue;
                }
                blob_seen.insert(first, (len, contiguous));
                let count = (len as usize).div_ceil(COW_PAGE_PAYLOAD);
                if contiguous {
                    for i in 0..count {
                        let id = first + i as u32;
                        if tree_pages.contains(&id) || !pages.insert(id) {
                            return Err(invalid_meta("COW blob page overlap"));
                        }
                    }
                } else {
                    let mut page_id = first;
                    for i in 0..count {
                        if tree_pages.contains(&page_id) || !pages.insert(page_id) {
                            return Err(invalid_meta("COW blob page overlap"));
                        }
                        if i + 1 < count {
                            let raw = self.read_physical_raw(page_id)?;
                            let (next, _) = decode_blob_page(&raw)?;
                            page_id = next;
                        }
                    }
                }
            }
        }
        let _ = &mut tree_pages;
        Ok(pages)
    }
}

#[test]
fn cow_atomic_mutation_failure_rolls_back_without_partial_state() {
    let dir = tmpdir("atomic");
    let mut store = open_at(&dir);
    store
        .update_meta_fields(b"keep", |f| f.mode = Some(0o600))
        .unwrap();
    store
        .update_xattr(b"keep", XattrOp::Set(b"user.k".to_vec(), b"v".to_vec()))
        .unwrap();
    store.sync_meta().unwrap();
    let path = dir.join(".sandswap-meta");
    let before_bytes = std::fs::read(&path).unwrap();
    let before_usage = store.usage_for_test();
    store.set_fail_blob_write_for_test(true);
    assert!(store
        .update_xattr(
            b"new",
            XattrOp::Set(b"user.big".to_vec(), vec![7u8; 2000])
        )
        .is_err());
    assert_eq!(store.usage_for_test(), before_usage);
    assert!(store.get_meta(b"new").unwrap().is_none());
    assert_eq!(store.get_xattr(b"new", b"user.big").unwrap(), None);
    assert_eq!(std::fs::read(&path).unwrap(), before_bytes);
    assert!(store.test_inflight_clean());
    store.set_fail_blob_write_for_test(false);
    store.check_tree_invariants(CowTree::Meta).unwrap();
    store.check_tree_invariants(CowTree::Xattr).unwrap();
    store.verify_accounting().unwrap();
    store
        .update_xattr(
            b"new",
            XattrOp::Set(b"user.big".to_vec(), vec![7u8; 2000]),
        )
        .unwrap();
    store.verify_accounting().unwrap();
    store.sync_meta().unwrap();
    drop(store);
    let store = open_at(&dir);
    assert_eq!(store.get_xattr(b"new", b"user.big").unwrap().unwrap().len(), 2000);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow_commit_stage_failure_recovers_previous_generation() {
    for stage in 1..=4u8 {
        let dir = tmpdir(&format!("stage{stage}"));
        let mut store = open_at(&dir);
        store
            .update_meta_fields(b"etc/hosts", |f| {
                f.mode = Some(0o600);
                f.uid = Some(7);
            })
            .unwrap();
        store
            .update_xattr(
                b"etc/hosts",
                XattrOp::Set(b"user.k".to_vec(), b"old".to_vec()),
            )
            .unwrap();
        store.sync_meta().unwrap();
        store.set_fail_commit_stage_for_test(stage);
        store
            .update_meta_fields(b"etc/hosts", |f| {
                f.mode = Some(0o640);
                f.uid = Some(8);
            })
            .unwrap();
        store
            .update_xattr(
                b"etc/hosts",
                XattrOp::Set(b"user.k".to_vec(), b"new".to_vec()),
            )
            .unwrap();
        assert!(store.sync_meta().is_err());
        assert!(store.check_health().is_err());
        assert!(store
            .update_meta_fields(b"etc/hosts", |f| f.mode = Some(0o644))
            .is_err());
        assert!(store.test_inflight_clean());
        drop(store);
        let mut store = open_at(&dir);
        let meta = store.get_meta(b"etc/hosts").unwrap().unwrap();
        if stage <= 3 {
            assert_eq!((meta.mode, meta.uid), (Some(0o600), Some(7)));
            assert_eq!(
                store.get_xattr(b"etc/hosts", b"user.k").unwrap().unwrap(),
                b"old"
            );
        } else {
            assert_eq!((meta.mode, meta.uid), (Some(0o640), Some(8)));
            assert_eq!(
                store.get_xattr(b"etc/hosts", b"user.k").unwrap().unwrap(),
                b"new"
            );
        }
        store.check_tree_invariants(CowTree::Meta).unwrap();
        store.check_tree_invariants(CowTree::Xattr).unwrap();
        store.verify_accounting().unwrap();
        store
            .update_meta_fields(b"etc/after", |f| f.mode = Some(0o644))
            .unwrap();
        store.sync_meta().unwrap();
        drop(store);
        let store = open_at(&dir);
        assert_eq!(store.get_meta(b"etc/after").unwrap().unwrap().mode, Some(0o644));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn cow_shared_blobs_three_links_overwrite_and_compaction_dedup() {
    let dir = tmpdir("shared3");
    let big = vec![0x5Au8; 20_000];
    let big2 = vec![0xA5u8; 12_000];
    let mut store = open_at(&dir);
    store
        .update_meta_fields(b"a", |f| {
            f.uid = Some(1);
            f.mode = Some(0o600);
        })
        .unwrap();
    store
        .update_xattr(b"a", XattrOp::Set(b"user.big".to_vec(), big.clone()))
        .unwrap();
    store.copy_override_entry(b"a", b"b").unwrap();
    store.copy_override_entry(b"a", b"c").unwrap();
    store
        .update_meta_fields(b"d", |f| f.mode = Some(0o644))
        .unwrap();
    store
        .update_xattr(b"d", XattrOp::Set(b"user.big".to_vec(), big2.clone()))
        .unwrap();
    // Overwrite an existing destination, replacing its old metadata/blob.
    store.copy_override_entry(b"a", b"d").unwrap();
    store.sync_meta().unwrap();
    for p in [b"a".as_slice(), b"b", b"c", b"d"] {
        assert_eq!(
            store.get_xattr(p, b"user.big").unwrap().unwrap(),
            big,
            "path {:?}",
            p
        );
        let m = store.get_meta(p).unwrap().unwrap();
        assert_eq!((m.uid, m.mode), (Some(1), Some(0o600)));
    }
    store.compact().unwrap();
    let stats = store.test_page_stats().unwrap();
    let reachable = store.test_reachable_pages().unwrap();
    assert_eq!(stats.1, reachable.len(), "compaction left unreachable pages");
    assert_eq!(stats.0 as usize, reachable.len(), "compaction page high-water");
    store.sync_meta().unwrap();
    drop(store);
    let mut store = open_at(&dir);
    for p in [b"a".as_slice(), b"b", b"c", b"d"] {
        assert_eq!(store.get_xattr(p, b"user.big").unwrap().unwrap(), big);
    }
    // Removing links one by one must keep the shared extent alive until
    // the last reference is retired.
    store.remove_exact(b"a").unwrap();
    store.remove_exact(b"b").unwrap();
    store.sync_meta().unwrap();
    drop(store);
    let mut store = open_at(&dir);
    assert_eq!(store.get_xattr(b"c", b"user.big").unwrap().unwrap(), big);
    assert_eq!(store.get_xattr(b"d", b"user.big").unwrap().unwrap(), big);
    store.remove_exact(b"c").unwrap();
    store.sync_meta().unwrap();
    drop(store);
    let mut store = open_at(&dir);
    assert_eq!(store.get_xattr(b"d", b"user.big").unwrap().unwrap(), big);
    store.remove_exact(b"d").unwrap();
    store.compact().unwrap();
    assert!(store.get_meta(b"d").unwrap().is_none());
    assert_eq!(store.usage_for_test(), (0, 0, 0));
    store.verify_accounting().unwrap();
    let reachable = store.test_reachable_pages().unwrap();
    assert!(reachable.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow_exact_remove_prefix_visibility_and_zero_value_xattrs() {
    let dir = tmpdir("exact");
    let mut store = open_at(&dir);
    for p in [b"a".as_slice(), b"a/x", b"a0", b"ab"] {
        store
            .update_meta_fields(p, |f| f.mode = Some(0o600))
            .unwrap();
        store
            .update_xattr(p, XattrOp::Set(b"user.v".to_vec(), p.to_vec()))
            .unwrap();
    }
    let visible = store.visible_entries_with_prefix(b"a").unwrap();
    let keys: Vec<Vec<u8>> = visible.into_iter().map(|(k, _)| k).collect();
    assert_eq!(keys, vec![b"a".to_vec(), b"a/x".to_vec()]);
    assert_eq!(store.visible_count().unwrap(), 4);
    store.remove_exact(b"a").unwrap();
    assert!(store.get_meta(b"a").unwrap().is_none());
    assert_eq!(store.get_xattr(b"a", b"user.v").unwrap(), None);
    assert_eq!(
        store.get_xattr(b"a/x", b"user.v").unwrap().unwrap(),
        b"a/x"
    );
    assert_eq!(
        store.get_xattr(b"a0", b"user.v").unwrap().unwrap(),
        b"a0"
    );
    assert_eq!(
        store.get_xattr(b"ab", b"user.v").unwrap().unwrap(),
        b"ab"
    );
    // A mask-only path is deleted when its last virtual xattr is forgotten.
    store
        .update_xattr(b"temp", XattrOp::Set(b"user.x".to_vec(), vec![1; 1000]))
        .unwrap();
    store
        .update_xattr(b"temp", XattrOp::Forget(b"user.x".to_vec()))
        .unwrap();
    assert!(store.get_meta(b"temp").unwrap().is_none());
    assert_eq!(store.get_xattr(b"temp", b"user.x").unwrap(), None);
    assert!(store
        .update_xattr(b"temp", XattrOp::Forget(b"user.x".to_vec()))
        .is_err());
    store
        .update_xattr(b"temp", XattrOp::Mask(b"user.masked".to_vec()))
        .unwrap();
    assert!(store.get_meta(b"temp").unwrap().is_some());
    store
        .update_xattr(b"temp", XattrOp::Forget(b"user.masked".to_vec()))
        .unwrap();
    assert!(store.get_meta(b"temp").unwrap().is_none());
    store.verify_accounting().unwrap();
    store.check_tree_invariants(CowTree::Meta).unwrap();
    store.check_tree_invariants(CowTree::Xattr).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow_randomized_operations_preserve_model_tree_and_accounting() {
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    struct ModelEntry {
        uid: Option<u32>,
        gid: Option<u32>,
        mode: Option<u32>,
        xattrs: std::collections::BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    }
    fn entry_empty(e: &ModelEntry) -> bool {
        e.uid.is_none() && e.gid.is_none() && e.mode.is_none() && e.xattrs.is_empty()
    }
    let dir = tmpdir("model");
    let mut store = open_at(&dir);
    let mut model: std::collections::BTreeMap<Vec<u8>, ModelEntry> =
        std::collections::BTreeMap::new();
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut rnd = |max: u32| -> u32 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        if max == 0 { 0 } else { (state % max as u64) as u32 }
    };
    let roots = [b"a", b"b", b"c"];
    for step in 0..700u32 {
        let root = roots[rnd(3) as usize];
        let suffix = rnd(8);
        let rel = if rnd(2) == 0 {
            root.to_vec()
        } else {
            [root.as_slice(), b"/", format!("f{suffix}").as_bytes()].concat()
        };
        let op = rnd(9);
        match op {
            0 => {
                let mode = 0o600 + rnd(8);
                let uid = rnd(100);
                let gid = rnd(100);
                store
                    .update_meta_fields(&rel, |f| {
                        f.mode = Some(mode);
                        f.uid = Some(uid + 1);
                        f.gid = Some(gid + 1);
                    })
                    .unwrap();
                let e = model.entry(rel.clone()).or_default();
                e.mode = Some(mode);
                e.uid = Some(uid + 1);
                e.gid = Some(gid + 1);
            }
            1 | 2 => {
                let name = format!("user.x{}", rnd(5)).into_bytes();
                let len = if rnd(4) == 0 { 700 + rnd(1000) as usize } else { 1 + rnd(30) as usize };
                let value = vec![(step as u8).wrapping_add(rnd(200) as u8); len];
                store
                    .update_xattr(
                        &rel,
                        XattrOp::Set(name.clone(), value.clone()),
                    )
                    .unwrap();
                let e = model.entry(rel.clone()).or_default();
                e.xattrs.insert(name, Some(value));
            }
            3 => {
                let name = format!("user.x{}", rnd(5)).into_bytes();
                store
                    .update_xattr(&rel, XattrOp::Mask(name.clone()))
                    .unwrap();
                let e = model.entry(rel.clone()).or_default();
                e.xattrs.insert(name, None);
            }
            4 => {
                let name = format!("user.x{}", rnd(5)).into_bytes();
                if model
                    .get(&rel)
                    .and_then(|e| e.xattrs.get(&name))
                    .is_some_and(|v| v.is_some())
                {
                    store
                        .update_xattr(&rel, XattrOp::Forget(name.clone()))
                        .unwrap();
                    let e = model.get_mut(&rel).unwrap();
                    e.xattrs.remove(&name);
                    if entry_empty(e) {
                        model.remove(&rel);
                    }
                }
            }
            5 => {
                let existed = model.remove(&rel).is_some();
                if existed || store.get_meta(&rel).unwrap().is_some() {
                    store.remove_exact(&rel).unwrap();
                }
                if !existed {
                    // Store may have an entry for a path whose model was
                    // removed only through a subtree operation; mirror store.
                    model.remove(&rel);
                }
            }
            6 => {
                let prefix = root.to_vec();
                store.remove_tree(&prefix).unwrap();
                model.retain(|k, _| k.as_slice() != prefix.as_slice() && !k.starts_with(&[prefix.as_slice(), b"/"].concat()));
            }
            7 => {
                let old_root = roots[rnd(3) as usize];
                let new_root = roots[rnd(3) as usize];
                if old_root != new_root {
                    let old_rel = old_root.to_vec();
                    let new_rel = new_root.to_vec();
                    let old_prefix = [old_root.as_slice(), b"/"].concat();
                    let new_prefix = [new_root.as_slice(), b"/"].concat();
                    let old_names: Vec<Vec<u8>> = model
                        .keys()
                        .filter(|k| k.as_slice() == old_root || k.starts_with(&old_prefix))
                        .cloned()
                        .collect();
                    let conflicts = old_names.iter().any(|k| {
                        let mapped = [new_root.as_slice(), &k[old_root.len()..]].concat();
                        model.contains_key(&mapped)
                    });
                    if conflicts {
                        assert_eq!(
                            store.rename_prefix(&old_rel, &new_rel).unwrap_err().raw_os_error(),
                            Some(libc::EEXIST)
                        );
                    } else {
                        store.rename_prefix(&old_rel, &new_rel).unwrap();
                        let moved: Vec<(Vec<u8>, ModelEntry)> = old_names
                            .iter()
                            .map(|k| {
                                let e = model.remove(k).unwrap();
                                let mapped =
                                    [new_root.as_slice(), &k[old_root.len()..]].concat();
                                (mapped, e)
                            })
                            .collect();
                        model.extend(moved);
                    }
                }
            }
            _ => {
                let src = roots[rnd(3) as usize];
                let dst = roots[rnd(3) as usize];
                if src != dst {
                    let src_rel = src.to_vec();
                    let dst_rel = dst.to_vec();
                    let src_prefix = [src.as_slice(), b"/"].concat();
                    let dst_prefix = [dst.as_slice(), b"/"].concat();
                    let src_entry = model.get(&src_rel).cloned();
                    // Only copy entries whose destination subtree can be
                    // replaced without conflicting with another copy.
                    if let Some(e) = src_entry {
                        if !model.keys().any(|k| {
                            k.as_slice() != dst_rel.as_slice() && k.starts_with(&dst_prefix)
                        }) {
                            store.copy_override_entry(&src_rel, &dst_rel).unwrap();
                            model.remove(&dst_rel);
                            let dst_entry = ModelEntry {
                                uid: e.uid,
                                gid: e.gid,
                                mode: e.mode,
                                xattrs: e.xattrs,
                            };
                            model.insert(dst_rel, dst_entry);
                        }
                    }
                }
            }
        }
        if step % 37 == 0 {
            for tree in [CowTree::Meta, CowTree::Xattr] {
                store.check_tree_invariants(tree).unwrap();
            }
            store.verify_accounting().unwrap();
            for (key, e) in &model {
                let got = store.get_override(key).unwrap().unwrap();
                assert_eq!(got.uid, e.uid, "uid {:?}", key);
                assert_eq!(got.gid, e.gid, "gid {:?}", key);
                assert_eq!(got.mode, e.mode, "mode {:?}", key);
                let want_x: HashMap<Vec<u8>, Vec<u8>> = e
                    .xattrs
                    .iter()
                    .filter_map(|(k, v)| v.clone().map(|v| (k.clone(), v)))
                    .collect();
                assert_eq!(got.xattrs, want_x, "xattrs {:?}", key);
                let want_masked: std::collections::HashSet<Vec<u8>> = e
                    .xattrs
                    .iter()
                    .filter_map(|(k, v)| v.is_none().then(|| k.clone()))
                    .collect();
                assert_eq!(got.xattr_removed, want_masked, "masked {:?}", key);
            }
            for key in model.keys() {
                assert!(store.get_meta(key).unwrap().is_some());
            }
        }
        if step % 180 == 0 && step > 0 {
            store.sync_meta().unwrap();
            store.compact().unwrap();
            drop(store);
            store = open_at(&dir);
            assert!(store.get_meta(b"__absent__").unwrap().is_none());
        }
    }
    store.sync_meta().unwrap();
    store.compact().unwrap();
    store.verify_accounting().unwrap();
    let stats = store.test_page_stats().unwrap();
    let reachable = store.test_reachable_pages().unwrap();
    assert_eq!(stats.1, reachable.len());
    let _ = std::fs::remove_dir_all(&dir);
}

impl CowMetaStore {
    fn hdr_test_corrupt_root(&self) {
        let root = self.header.root_meta;
        let off = COW_DATA_START + root as u64 * COW_PAGE_SIZE as u64;
        let mut page = vec![0u8; COW_PAGE_SIZE];
        cow_read_at(&self.file, off, &mut page).unwrap();
        page[COW_PAGE_HDR] ^= 0xff;
        cow_write_at(&self.file, off, &page).unwrap();
    }

    fn test_page_stats(&mut self) -> io::Result<(u32, usize, u64)> {
        self.poll_done()?;
        self.drain_pending_free(usize::MAX)?;
        self.ensure_bitmap()?;
        let bm = self.bitmap.as_ref().unwrap();
        let mut allocated = 0usize;
        for i in 0..self.header.next_page as usize {
            if bm[i / 8] & (1 << (i % 8)) != 0 {
                allocated += 1;
            }
        }
        Ok((
            self.header.next_page,
            allocated,
            cow_file_len(&self.file)?,
        ))
    }
}

#[test]
fn rename_prefix_reads_only_exact_key_and_descendants() {
    let dir = tmpdir("rename-prefix-narrow");
    {
        let mut store = open_at(&dir);
        let mut entries: Vec<(Vec<u8>, MetaFields)> = Vec::new();
        let make = |path: String| {
            (
                path.into_bytes(),
                MetaFields {
                    mode: Some(0o600),
                    ..Default::default()
                },
            )
        };
        entries.push(make("pkg".to_string()));
        entries.push(make("pkg/child".to_string()));
        for i in 0..5000u32 {
            entries.push(make(format!("pkg-{i:06}")));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        store.bulk_load_meta_for_test(entries).unwrap();
        store.sync_meta().unwrap();
    }
    let mut store = open_at(&dir);
    let (_, _, reads_before, _, _, _, _, _) = store.io_stats();
    store.rename_prefix(b"pkg", b"dst").unwrap();
    let (_, _, reads_after, _, _, _, _, _) = store.io_stats();
    assert!(
        reads_after - reads_before < 50,
        "rename read {} unrelated pages",
        reads_after - reads_before
    );
    assert!(store.get_meta(b"dst").unwrap().is_some());
    assert!(store.get_meta(b"dst/child").unwrap().is_some());
    assert!(store.get_meta(b"pkg").unwrap().is_none());
    assert!(store.get_meta(b"pkg-000000").unwrap().is_some());
    store.sync_meta().unwrap();
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

mod security_tests {
    use super::*;

    #[test]
    fn cow_header_corruption_and_redirect_validation_fail_closed() {
        let mut dir = std::env::temp_dir();
        dir.push(format!("sandswap-cow-sec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        {
            let upper = File::open(&dir).unwrap();
            let mut store = CowMetaStore::open(&upper).unwrap();
            assert_eq!(
                store
                    .update_meta_fields(b"docs", |f| f.redirect = Some(b"../escape".to_vec()))
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EINVAL)
            );
            store
                .update_xattr(
                    b"etc/hosts",
                    XattrOp::Set(b"user.k".to_vec(), b"v".to_vec()),
                )
                .unwrap();
        }
        let path = dir.join(".sandswap-meta");
        let mut data = std::fs::read(&path).unwrap();
        data[0] ^= 0xff;
        data[COW_HDR_B_OFF as usize] ^= 0xff;
        std::fs::write(&path, &data).unwrap();
        let upper = File::open(&dir).unwrap();
        let err = match CowMetaStore::open(&upper) {
            Ok(_) => panic!("corrupt COW headers must fail closed"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn rewrite_headers(bytes: &mut [u8], f: impl FnOnce(&mut CowHeader)) {
        let len = bytes.len() as u64;
        let mut h = decode_cow_header(&bytes[..COW_HDR_LEN], len).unwrap();
        f(&mut h);
        let raw = encode_cow_header(&h);
        bytes[..COW_HDR_LEN].copy_from_slice(&raw);
        let off = COW_HDR_B_OFF as usize;
        bytes[off..off + COW_HDR_LEN].copy_from_slice(&raw);
    }

    #[test]
    fn cow_header_and_bitmap_alternation_fail_closed() {
        let dir = std::env::temp_dir().join(format!("sandswap-cow-alt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        {
            let upper = File::open(&dir).unwrap();
            let mut store = CowMetaStore::open(&upper).unwrap();
            store
                .update_meta_fields(b"etc/hosts", |f| f.mode = Some(0o644))
                .unwrap();
            store.sync_meta().unwrap();
            store
                .update_meta_fields(b"etc/hosts", |f| f.mode = Some(0o600))
                .unwrap();
            store.sync_meta().unwrap();
        }
        let path = dir.join(".sandswap-meta");
        let bytes = std::fs::read(&path).unwrap();
        let len = bytes.len() as u64;
        let ha = decode_cow_header(&bytes[..COW_HDR_LEN], len).unwrap();
        let off = COW_HDR_B_OFF as usize;
        let hb = decode_cow_header(&bytes[off..off + COW_HDR_LEN], len).unwrap();
        assert_ne!(ha.generation, hb.generation);
        let active = if ha.generation > hb.generation {
            &ha
        } else {
            &hb
        };
        let upper = File::open(&dir).unwrap();
        let store = CowMetaStore::open(&upper).unwrap();
        assert_eq!(
            store.get_meta(b"etc/hosts").unwrap().unwrap().mode,
            Some(0o600)
        );
        drop(store);

        let reject = |image: &[u8]| {
            std::fs::write(&path, image).unwrap();
            assert_eq!(
                CowMetaStore::open(&upper).err().unwrap().kind(),
                io::ErrorKind::InvalidData
            );
        };
        // A lone valid copy could predate the most recent chmod.
        for offset in [0, off] {
            let mut broken = bytes.clone();
            broken[offset] ^= 0xff;
            reject(&broken);
        }

        // Valid CRCs cannot resolve conflicting or nonconsecutive generations.
        for generation in [ha.generation, ha.generation + 2] {
            let mut conflict = bytes.clone();
            let mut other = hb.clone();
            other.generation = generation;
            conflict[off..off + COW_HDR_LEN].copy_from_slice(&encode_cow_header(&other));
            reject(&conflict);
        }

        // Corrupting the active bitmap copy fails mutations closed.
        let mut bad_bitmap = bytes.clone();
        let boff = if active.bitmap_copy == 0 {
            COW_BITMAP_A_OFF as usize
        } else {
            COW_BITMAP_B_OFF as usize
        };
        bad_bitmap[boff] ^= 0xff;
        std::fs::write(&path, &bad_bitmap).unwrap();
        let mut store = CowMetaStore::open(&File::open(&dir).unwrap()).unwrap();
        assert!(store.get_meta(b"etc/hosts").unwrap().is_some());
        assert_eq!(
            store
                .update_meta_fields(b"etc/hosts", |f| f.mode = Some(0o644))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cow_corruption_matrix_and_boundary_checks() {
        let root = std::env::temp_dir().join(format!("sandswap-cow-matrix-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let seq = std::cell::Cell::new(0usize);
        let write_case = |bytes: &[u8]| -> PathBuf {
            let n = seq.get() + 1;
            seq.set(n);
            let dir = root.join(format!("case-{}", n));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(".sandswap-meta"), bytes).unwrap();
            dir
        };
        let fixture_dir = root.join("fixture");
        std::fs::create_dir_all(&fixture_dir).unwrap();
        let (fixture, header, blob_first) = {
            let upper = File::open(&fixture_dir).unwrap();
            let mut store = CowMetaStore::open(&upper).unwrap();
            store
                .update_meta_fields(b"etc/hosts", |f| {
                    f.mode = Some(0o644);
                    f.uid = Some(1000);
                })
                .unwrap();
            store
                .update_xattr(b"etc/hosts", XattrOp::Set(b"user.small".to_vec(), b"v".to_vec()))
                .unwrap();
            let big = vec![0x5Au8; 64 * 1024];
            store
                .update_xattr(b"etc/hosts", XattrOp::Set(b"user.big".to_vec(), big))
                .unwrap();
            store.sync_meta();
            let header = store.header.clone();
            let key = xattr_tree_key(b"etc/hosts", b"user.big");
            let raw = store.lookup_raw(CowTree::Xattr, &key).unwrap().unwrap();
            let blob_first = match CowXattrVal::decode(&raw).unwrap() {
                CowXattrVal::Blob { first, .. } => first,
                _ => panic!("expected blob xattr"),
            };
            (std::fs::read(fixture_dir.join(".sandswap-meta")).unwrap(), header, blob_first)
        };
        let open_ok = |bytes: &[u8]| -> CowMetaStore {
            let dir = write_case(bytes);
            let upper = File::open(&dir).unwrap();
            CowMetaStore::open(&upper).unwrap()
        };
        let open_err = |bytes: &[u8]| -> io::Error {
            let dir = write_case(bytes);
            let upper = File::open(&dir).unwrap();
            match CowMetaStore::open(&upper) {
                Ok(_) => panic!("expected open to fail closed"),
                Err(e) => e,
            }
        };
        // Basic valid fixture opens and reads.
        {
            let store = open_ok(&fixture);
            assert!(store.get_meta(b"etc/hosts").unwrap().is_some());
            assert_eq!(
                store.get_xattr(b"etc/hosts", b"user.small").unwrap(),
                Some(b"v".to_vec())
            );
        }
        // Both header slots must be verifiable.
        {
            let mut b = fixture.clone();
            b[0] ^= 0xff;
            assert_eq!(open_err(&b).kind(), io::ErrorKind::InvalidData);
            let mut both = b;
            both[COW_HDR_B_OFF as usize] ^= 0xff;
            assert_eq!(open_err(&both).kind(), io::ErrorKind::InvalidData);
        }
        for mutate in [
            (|h: &mut CowHeader| h.flags = 0x40) as fn(&mut CowHeader),
            |h: &mut CowHeader| h.live_paths = MAX_META_ENTRIES as u32 + 1,
            |h: &mut CowHeader| h.xattr_bytes = MAX_XATTR_BYTES as u64 + 1,
            |h: &mut CowHeader| h.meta_bytes = MAX_SNAPSHOT_BYTES as u64 + 1,
            |h: &mut CowHeader| {
                h.meta_bytes = MAX_SNAPSHOT_BYTES as u64;
                h.xattr_bytes = 1;
            },
            |h: &mut CowHeader| h.next_page = COW_BITMAP_MAX_PAGES as u32 + 1,
            |h: &mut CowHeader| h.bitmap_copy = 2,
            |h: &mut CowHeader| h.root_meta = h.next_page,
        ] {
            let mut b = fixture.clone();
            rewrite_headers(&mut b, mutate);
            assert_eq!(open_err(&b).kind(), io::ErrorKind::InvalidData);
        }
        // Version mismatch fails closed even with valid header CRC.
        {
            let mut b = fixture.clone();
            let len = b.len() as u64;
            let h = decode_cow_header(&b[..COW_HDR_LEN], len).unwrap();
            let raw = {
                let mut tmp = encode_cow_header(&h);
                tmp[8] = 0x7f;
                let crc = cow_crc32(&tmp[..60]);
                tmp[60..64].copy_from_slice(&crc.to_le_bytes());
                tmp
            };
            b[..COW_HDR_LEN].copy_from_slice(&raw);
            b[COW_HDR_B_OFF as usize..COW_HDR_B_OFF as usize + COW_HDR_LEN]
                .copy_from_slice(&raw);
            assert_eq!(open_err(&b).kind(), io::ErrorKind::InvalidData);
        }
        // Bitmap CRC mismatch: reads still work, mutation fails closed.
        {
            let mut b = fixture.clone();
            rewrite_headers(&mut b, |h| h.bitmap_crc ^= 0xffff);
            let mut store = open_ok(&b);
            assert!(store.get_meta(b"etc/hosts").unwrap().is_some());
            assert_eq!(
                store
                    .update_meta_fields(b"etc/other", |f| f.mode = Some(0o600))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
        // Active bitmap marking beyond next_page fails closed on mutation.
        {
            let mut b = fixture.clone();
            let boff = if header.bitmap_copy == 0 {
                COW_BITMAP_A_OFF as usize
            } else {
                COW_BITMAP_B_OFF as usize
            };
            let id = header.next_page as usize;
            assert!(id < COW_BITMAP_MAX_PAGES);
            b[boff + id / 8] |= 1 << (id % 8);
            let crc = cow_crc32(&b[boff..boff + COW_BITMAP_BYTES]);
            rewrite_headers(&mut b, |h| h.bitmap_crc = crc);
            let mut store = open_ok(&b);
            assert_eq!(
                store
                    .update_meta_fields(b"etc/other", |f| f.mode = Some(0o600))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
        // Active bitmap freeing a live root fails closed on mutation.
        {
            let mut b = fixture.clone();
            if header.root_meta != COW_ROOT_NONE {
                let boff = if header.bitmap_copy == 0 {
                    COW_BITMAP_A_OFF as usize
                } else {
                    COW_BITMAP_B_OFF as usize
                };
                let id = header.root_meta as usize;
                b[boff + id / 8] &= !(1 << (id % 8));
                let crc = cow_crc32(&b[boff..boff + COW_BITMAP_BYTES]);
                rewrite_headers(&mut b, |h| h.bitmap_crc = crc);
                let mut store = open_ok(&b);
                assert_eq!(
                    store
                        .update_meta_fields(b"etc/other", |f| f.mode = Some(0o600))
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::InvalidData
                );
            }
        }
        // Root page payload corruption fails closed on lookup.
        {
            let mut b = fixture.clone();
            let off = COW_DATA_START + header.root_meta as u64 * COW_PAGE_SIZE as u64;
            b[off as usize + COW_PAGE_HDR] ^= 0xff;
            let store = open_ok(&b);
            assert_eq!(
                store.get_meta(b"etc/hosts").unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
        // Blob payload corruption fails getxattr but not unrelated metadata reads.
        {
            let mut b = fixture.clone();
            let off = COW_DATA_START + blob_first as u64 * COW_PAGE_SIZE as u64;
            b[off as usize + COW_PAGE_HDR + 7] ^= 0xff;
            let store = open_ok(&b);
            assert_eq!(
                store
                    .get_xattr(b"etc/hosts", b"user.big")
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
            assert!(store.get_meta(b"etc/hosts").unwrap().is_some());
        }
        // Too-short header file and truncated payload file both fail closed.
        {
            let b = fixture[..200].to_vec();
            assert_eq!(open_err(&b).kind(), io::ErrorKind::InvalidData);
            let b = fixture[..4160].to_vec();
            let store = open_ok(&b);
            assert!(store.get_meta(b"etc/hosts").is_err());
        }
        // Guest-controlled keys cannot name host/internal metadata files or escape.
        {
            let mut store = open_ok(&fixture);
            let bad_paths: &[&[u8]] = &[
                b"../escape",
                b"etc/../../escape",
                b"/etc/hosts",
                b"etc//hosts",
                b"etc/./hosts",
                b"etc/.sandswap-meta",
                b"etc/.sandswap-meta.tmp",
                b"etc/.wh.foo",
                b".sandswap-meta",
                b".sandswap-meta",
            ];
            for bad in bad_paths {
                assert_eq!(
                    store
                        .update_meta_fields(bad, |f| f.mode = Some(0o600))
                        .unwrap_err()
                        .raw_os_error(),
                    Some(libc::EINVAL)
                );
                assert_eq!(
                    store.get_meta(bad).unwrap_err().raw_os_error(),
                    Some(libc::EINVAL)
                );
                assert_eq!(
                    store.list_xattrs(bad).unwrap_err().raw_os_error(),
                    Some(libc::EINVAL)
                );
            }
            let with_nul = b"etc/\0hosts";
            assert_eq!(
                store.get_meta(with_nul).unwrap_err().raw_os_error(),
                Some(libc::EINVAL)
            );
            assert_eq!(
                store
                    .visible_entries_with_prefix(b"../x")
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EINVAL)
            );
            assert_eq!(
                store
                    .get_xattr(b"etc/hosts", b"")
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EINVAL)
            );
            assert_eq!(
                store
                    .get_xattr(b"etc/hosts", &vec![b'a'; MAX_XATTR_NAME + 1])
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EINVAL)
            );
            assert_eq!(
                store
                    .update_xattr(
                        b"etc/hosts",
                        XattrOp::Set(b"user.bad\0name".to_vec(), b"v".to_vec())
                    )
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::E2BIG)
            );
            assert_eq!(
                store
                    .update_meta_fields(b"docs", |f| f.redirect = Some(b"../escape".to_vec()))
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EINVAL)
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[test]
fn long_metadata_keys_and_prefix_rename_stay_within_page_capacity() {
    let dir = tmpdir("long-keys");
    let base = {
        let mut p = b"d".to_vec();
        let mut i = 0usize;
        while p.len() < 4068 {
            p.push(b'/');
            let n = if i % 2 == 0 { 200 } else { 100 };
            p.extend(std::iter::repeat(b'a' + (i % 20) as u8).take(n));
            i += 1;
        }
        p.truncate(4068);
        p
    };
    let mut keys = Vec::new();
    for i in 0..128u32 {
        let mut k = base.clone();
        k.extend_from_slice(format!("/f{i:04}").as_bytes());
        assert!(k.len() <= MAX_PATH_LEN);
        keys.push(k);
    }
    {
        let mut store = open_at(&dir);
        let entries: Vec<(Vec<u8>, MetaFields)> = keys
            .iter()
            .map(|k| {
                (
                    k.clone(),
                    MetaFields {
                        uid: Some(1000),
                        gid: Some(1000),
                        mode: Some(0o644),
                        redirect: None,
                    },
                )
            })
            .collect();
        store.bulk_load_meta_for_test(entries).unwrap();
        let xname = {
            let mut n = b"user.".to_vec();
            n.extend(std::iter::repeat(b'n').take(MAX_XATTR_NAME - n.len()));
            n
        };
        for k in keys.iter().take(8) {
            store
                .update_xattr(k, XattrOp::Set(xname.clone(), vec![0x5A; 32]))
                .unwrap();
        }
        store.sync_meta().unwrap();
        store.check_tree_invariants(CowTree::Meta).unwrap();
        store.check_tree_invariants(CowTree::Xattr).unwrap();
        store.verify_accounting().unwrap();
        store.rename_prefix(b"d", b"renamed-long-target").unwrap();
        store.sync_meta().unwrap();
        store.check_tree_invariants(CowTree::Meta).unwrap();
        store.check_tree_invariants(CowTree::Xattr).unwrap();
        store.verify_accounting().unwrap();
        for k in &keys {
            let mut nk = b"renamed-long-target".to_vec();
            nk.extend_from_slice(&k[b"d".len()..]);
            assert!(nk.len() <= MAX_PATH_LEN);
            assert!(store.get_meta(k).unwrap().is_none());
            assert_eq!(store.get_meta(&nk).unwrap().unwrap().mode, Some(0o644));
        }
        for k in keys.iter().take(8) {
            let mut nk = b"renamed-long-target".to_vec();
            nk.extend_from_slice(&k[b"d".len()..]);
            assert_eq!(
                store.get_xattr(&nk, &xname).unwrap().unwrap(),
                vec![0x5A; 32]
            );
        }
        store.compact().unwrap();
        store.sync_meta().unwrap();
    }
    let mut store = open_at(&dir);
    store.check_tree_invariants(CowTree::Meta).unwrap();
    store.check_tree_invariants(CowTree::Xattr).unwrap();
    store.verify_accounting().unwrap();
    let last = {
        let mut k = b"renamed-long-target".to_vec();
        k.extend_from_slice(&keys[127][b"d".len()..]);
        k
    };
    assert!(store.get_meta(&last).unwrap().is_some());
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn hardlink_internal_xattr_counts_toward_the_global_budget() {
    let dir = tmpdir("hardlink-budget");
    let mut store = open_at(&dir);
    store
        .update_meta_fields(b"a", |f| f.mode = Some(0o600))
        .unwrap();
    let value = vec![0xABu8; 60_000];
    store
        .update_xattr(b"a", XattrOp::Set(HARDLINK_XATTR.to_vec(), value.clone()))
        .unwrap();
    assert_eq!(
        store.live_xattr_bytes(),
        (HARDLINK_XATTR.len() + value.len() + 8) as u64
    );
    store.verify_accounting().unwrap();
    let mut hit = false;
    for i in 0..100u32 {
        match store.update_xattr(
            b"b",
            XattrOp::Set(format!("user.k{i}").into_bytes(), vec![1u8; 60_000]),
        ) {
            Ok(()) => {}
            Err(e) => {
                assert_eq!(e.raw_os_error(), Some(libc::ENOSPC));
                hit = true;
                break;
            }
        }
    }
    assert!(hit, "the aggregate xattr budget must include internal hard-link metadata");
    store.verify_accounting().unwrap();
    store.remove_exact(b"a").unwrap();
    store.verify_accounting().unwrap();
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow_decoders_never_panic_on_arbitrary_bytes() {
    let mut state: u64 = 0x51a7_9c31_d2e4_f607;
    let mut next = || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (state >> 33) as u8
    };
    for len in [0usize, 1, 13, 14, 63, 64, 512, COW_PAGE_SIZE] {
        for _ in 0..64 {
            let mut buf: Vec<u8> = (0..len).map(|_| next()).collect();
            if len >= 8 {
                buf[..4].copy_from_slice(COW_PAGE_MAGIC);
                if len >= 16 {
                    buf[4] = (next() % 8) + 1;
                    buf[5] = next() % 4;
                    buf[12..16].copy_from_slice(&(next() as u32).to_le_bytes());
                }
            }
            if len >= COW_HDR_LEN {
                let _ = decode_cow_header(&buf[..COW_HDR_LEN], len as u64);
            }
            if len == COW_PAGE_SIZE {
                let _ = decode_cow_page(&buf);
            }
            let _ = decode_override_meta(&buf);
            let _ = decode_hardlink_paths(&buf);
            if let Ok(val) = CowXattrVal::decode(&buf) {
                let _ = val.encode();
            }
            let _ = valid_meta_path(&buf);
            let _ = valid_meta_xattr_name(&buf);
            let _ = valid_redirect_target(&buf);
        }
    }
}

#[test]
fn mixed_long_and_short_keys_split_by_byte_size() {
    let dir = tmpdir("mixed-split");
    let mut store = open_at(&dir);
    for i in 0..40u32 {
        store
            .update_meta_fields(format!("lq-short-{i:03}").as_bytes(), |f| {
                f.mode = Some(0o600)
            })
            .unwrap();
    }
    let mut key = b"lp".to_vec();
    store
        .update_meta_fields(&key, |f| f.mode = Some(0o755))
        .unwrap();
    for i in 0..16 {
        key.push(b'/');
        key.extend(std::iter::repeat(b'a' + (i % 20) as u8).take(250));
        store
            .update_meta_fields(&key, |f| f.mode = Some(0o755))
            .unwrap();
        store
            .update_meta_fields(format!("lq-mid-{i:02}").as_bytes(), |f| {
                f.mode = Some(0o644)
            })
            .unwrap();
    }
    store.sync_meta().unwrap();
    store.check_tree_invariants(CowTree::Meta).unwrap();
    store.verify_accounting().unwrap();
    let fd = store.get_meta(&key).unwrap().unwrap();
    assert_eq!(fd.mode, Some(0o755));
    store.remove_exact(&key).unwrap();
    store.compact().unwrap();
    store.check_tree_invariants(CowTree::Meta).unwrap();
    store.verify_accounting().unwrap();
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}
