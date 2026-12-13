// Copyright 2026 Sandswap. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! `SandswapFs`: dynamic FUSE filesystem router inside `virtiofsd`.
//!
//! Wraps a persistent `PassthroughFs` (serving `flat` and legacy read-only `overlay`
//! volumes with zero extra overhead) alongside a hot-swappable `Option<Arc<OverlayFsBackend>>`
//! installed per `vm.set-fs` generation for `overlay-rw` volumes.
//!
//! A single permanent virtio-fs device (tag `sandswap`) on a warm tinyVM can therefore
//! serve `flat`, `overlay`, and `overlay-rw` SandFS instances interchangeably without
//! hotplug, host `mount(2)`, or VM reboot.

use crate::filesystem::{
    Context, DirEntry, DirectoryIterator, Entry, Extensions, FileSystem, FilterEntry, FsOptions,
    GetxattrReply, ListxattrReply, Name, OpenOptions, OverlayActivation, SerializableFileSystem,
    SetattrValid, SetxattrFlags, ZeroCopyReader, ZeroCopyWriter, ROOT_ID,
};
use crate::fs_cache_req_handler::FsCacheReqHandler;
use crate::fuse::RemovemappingOne;
use crate::overlay::{
    is_overlay_handle, is_overlay_inode, OverlayConfig, OverlayDirIter, OverlayFsBackend,
};
use crate::passthrough::util::ebadf;
use crate::passthrough::{CachePolicy, Config as PassthroughConfig, PassthroughFs};
use crate::read_dir::ReadDir;
use std::ffi::CStr;
use std::fs::File;
use std::io;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, RwLock};
use std::time::Duration;

/// Unified directory iterator across `PassthroughFs` and `OverlayFsBackend`.
pub enum SandswapDirIter {
    Passthrough(ReadDir<Vec<u8>>),
    Overlay(OverlayDirIter),
}

impl DirectoryIterator for SandswapDirIter {
    fn next(&'_ mut self) -> Option<DirEntry<'_>> {
        match self {
            SandswapDirIter::Passthrough(it) => it.next(),
            SandswapDirIter::Overlay(it) => it.next(),
        }
    }
}

/// Pluggable Sandswap filesystem router implementing `FileSystem` + `SerializableFileSystem`.
pub struct SandswapFs {
    passthrough: PassthroughFs,
    cache_policy: CachePolicy,
    entry_timeout: Duration,
    attr_timeout: Duration,
    active_overlay: RwLock<Option<Arc<OverlayFsBackend>>>,
}

impl SandswapFs {
    pub fn open_root_node(&self) -> io::Result<()> {
        self.passthrough.open_root_node()
    }

    pub fn new(cfg: PassthroughConfig) -> io::Result<Self> {
        let cache_policy = cfg.cache_policy.clone();
        // Match PassthroughFs::new() cache-policy timeout derivation so overlay-rw
        // gets identical dentry/attribute caching under CachePolicy::Never/Always/Metadata.
        let timeout = match cache_policy {
            CachePolicy::Never | CachePolicy::Always | CachePolicy::Metadata => {
                Duration::from_secs(86400)
            }
            CachePolicy::Auto => Duration::from_secs(1),
            CachePolicy::None => Duration::from_secs(0),
        };
        let passthrough = PassthroughFs::new(cfg)?;
        Ok(SandswapFs {
            passthrough,
            cache_policy,
            entry_timeout: timeout,
            attr_timeout: timeout,
            active_overlay: RwLock::new(None),
        })
    }

    #[inline]
    fn active_overlay(&self) -> Option<Arc<OverlayFsBackend>> {
        self.active_overlay.read().unwrap().clone()
    }
}

impl FileSystem for SandswapFs {
    type Inode = u64;
    type Handle = u64;
    type DirIter = SandswapDirIter;

    fn revoke_agent_state(&self) {
        self.passthrough.revoke_agent_state();
        let prev = self.active_overlay.write().unwrap().take();
        if let Some(ovl) = prev {
            ovl.revoke_agent_state();
        }
    }

    fn agent_reference_count(&self) -> (u64, u64) {
        let (ph, pr) = self.passthrough.agent_reference_count();
        let (oh, or) = self
            .active_overlay()
            .map_or((0, 0), |ovl| ovl.agent_reference_count());
        (ph.saturating_add(oh), pr.saturating_add(or))
    }

    fn prepare_overlay(&self, spec: &OverlayActivation) -> io::Result<Arc<OverlayFsBackend>> {
        let backend = OverlayFsBackend::new(OverlayConfig {
            volume_dir: spec.volume_dir.clone(),
            cache_policy: self.cache_policy.clone(),
            entry_timeout: self.entry_timeout,
            attr_timeout: self.attr_timeout,
        })?;
        Ok(Arc::new(backend))
    }

    fn install_overlay(&self, overlay: Option<Arc<OverlayFsBackend>>) {
        let prev = {
            let mut slot = self.active_overlay.write().unwrap();
            std::mem::replace(&mut *slot, overlay)
        };
        if let Some(old) = prev {
            old.revoke_agent_state();
        }
    }

    fn init(&self, capable: FsOptions) -> io::Result<FsOptions> {
        self.passthrough.init(capable)
    }

    fn destroy(&self) {
        self.passthrough.destroy();
        let prev = self.active_overlay.write().unwrap().take();
        if let Some(ovl) = prev {
            ovl.revoke_agent_state();
        }
    }

    fn lookup(
        &self,
        ctx: Context,
        parent: u64,
        name: &Name<'_>,
        f_info: Option<FilterEntry>,
    ) -> io::Result<Entry> {
        if parent == ROOT_ID {
            if let Some(ovl) = self.active_overlay() {
                return ovl.lookup_alias(f_info);
            }
            return self.passthrough.lookup(ctx, parent, name, f_info);
        }
        if is_overlay_inode(parent) {
            let ovl = self.active_overlay().ok_or_else(ebadf)?;
            if parent == ovl.alias_ino {
                let child = match name.to_bytes() {
                    b"rootfs" => return ovl.lookup_root(None),
                    b"workspace" => &ovl.workspace,
                    b"home" => &ovl.home,
                    _ => return Err(io::Error::from_raw_os_error(libc::ENOENT)),
                };
                let pin = Arc::new(child.try_clone()?.into());
                let info = (
                    name.to_string_lossy().into_owned(),
                    pin,
                    super::statx(child, None)?,
                );
                return self.passthrough.lookup(ctx, ROOT_ID, name, Some(info));
            }
            return ovl.lookup(ctx, parent, name);
        }
        self.passthrough.lookup(ctx, parent, name, f_info)
    }

    fn forget(&self, ctx: Context, inode: u64, count: u64) {
        if is_overlay_inode(inode) {
            if let Some(ovl) = self.active_overlay() {
                ovl.forget(ctx, inode, count);
            }
        } else {
            self.passthrough.forget(ctx, inode, count);
        }
    }

    fn batch_forget(&self, ctx: Context, requests: Vec<(u64, u64)>) {
        let mut pt_reqs = Vec::new();
        let mut ovl_reqs = Vec::new();
        for (ino, cnt) in requests {
            if is_overlay_inode(ino) {
                ovl_reqs.push((ino, cnt));
            } else {
                pt_reqs.push((ino, cnt));
            }
        }
        if !pt_reqs.is_empty() {
            self.passthrough.batch_forget(ctx, pt_reqs);
        }
        if !ovl_reqs.is_empty() {
            if let Some(ovl) = self.active_overlay() {
                ovl.batch_forget(ctx, ovl_reqs);
            }
        }
    }

    fn getattr(
        &self,
        ctx: Context,
        inode: u64,
        handle: Option<u64>,
    ) -> io::Result<(libc::stat64, Duration)> {
        if is_overlay_inode(inode) {
            let ovl = self.active_overlay().ok_or_else(ebadf)?;
            return ovl.getattr(ctx, inode, handle);
        }
        self.passthrough.getattr(ctx, inode, handle)
    }

    fn setattr(
        &self,
        ctx: Context,
        inode: u64,
        attr: libc::stat64,
        handle: Option<u64>,
        valid: SetattrValid,
    ) -> io::Result<(libc::stat64, Duration)> {
        if is_overlay_inode(inode) {
            let ovl = self.active_overlay().ok_or_else(ebadf)?;
            return ovl.setattr(ctx, inode, attr, handle, valid);
        }
        self.passthrough.setattr(ctx, inode, attr, handle, valid)
    }

    fn readlink(&self, ctx: Context, inode: u64) -> io::Result<Vec<u8>> {
        if is_overlay_inode(inode) {
            let ovl = self.active_overlay().ok_or_else(ebadf)?;
            return ovl.readlink(ctx, inode);
        }
        self.passthrough.readlink(ctx, inode)
    }

    fn symlink(
        &self,
        ctx: Context,
        linkname: &CStr,
        parent: u64,
        name: &Name<'_>,
        extensions: Extensions,
    ) -> io::Result<Entry> {
        if is_overlay_inode(parent) {
            let ovl = self.active_overlay().ok_or_else(ebadf)?;
            return ovl.symlink(ctx, linkname, parent, name, extensions);
        }
        self.passthrough
            .symlink(ctx, linkname, parent, name, extensions)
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
        if is_overlay_inode(inode) {
            let ovl = self.active_overlay().ok_or_else(ebadf)?;
            return ovl.mknod(ctx, inode, name, mode, rdev, umask, extensions);
        }
        self.passthrough
            .mknod(ctx, inode, name, mode, rdev, umask, extensions)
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
        if is_overlay_inode(parent) {
            let ovl = self.active_overlay().ok_or_else(ebadf)?;
            return ovl.mkdir(ctx, parent, name, mode, umask, extensions);
        }
        self.passthrough
            .mkdir(ctx, parent, name, mode, umask, extensions)
    }

    fn unlink(&self, ctx: Context, parent: u64, name: &Name<'_>) -> io::Result<()> {
        if is_overlay_inode(parent) {
            let ovl = self.active_overlay().ok_or_else(ebadf)?;
            return ovl.unlink(ctx, parent, name);
        }
        self.passthrough.unlink(ctx, parent, name)
    }

    fn rmdir(&self, ctx: Context, parent: u64, name: &Name<'_>) -> io::Result<()> {
        if is_overlay_inode(parent) {
            let ovl = self.active_overlay().ok_or_else(ebadf)?;
            return ovl.rmdir(ctx, parent, name);
        }
        self.passthrough.rmdir(ctx, parent, name)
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
        match (is_overlay_inode(olddir), is_overlay_inode(newdir)) {
            (true, true) => {
                let ovl = self.active_overlay().ok_or_else(ebadf)?;
                ovl.rename(ctx, olddir, oldname, newdir, newname, flags)
            }
            (false, false) => self
                .passthrough
                .rename(ctx, olddir, oldname, newdir, newname, flags),
            _ => Err(io::Error::from_raw_os_error(libc::EXDEV)),
        }
    }

    fn link(
        &self,
        ctx: Context,
        inode: u64,
        newparent: u64,
        newname: &Name<'_>,
    ) -> io::Result<Entry> {
        match (is_overlay_inode(inode), is_overlay_inode(newparent)) {
            (true, true) => {
                let ovl = self.active_overlay().ok_or_else(ebadf)?;
                ovl.link(ctx, inode, newparent, newname)
            }
            (false, false) => self.passthrough.link(ctx, inode, newparent, newname),
            _ => Err(io::Error::from_raw_os_error(libc::EXDEV)),
        }
    }

    fn open(
        &self,
        ctx: Context,
        inode: u64,
        kill_priv: bool,
        flags: u32,
    ) -> io::Result<(Option<u64>, OpenOptions)> {
        if is_overlay_inode(inode) {
            let ovl = self.active_overlay().ok_or_else(ebadf)?;
            return ovl.open(ctx, inode, kill_priv, flags);
        }
        self.passthrough.open(ctx, inode, kill_priv, flags)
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
        if is_overlay_inode(parent) {
            let ovl = self.active_overlay().ok_or_else(ebadf)?;
            return ovl.create(ctx, parent, name, mode, kill_priv, flags, umask, extensions);
        }
        self.passthrough
            .create(ctx, parent, name, mode, kill_priv, flags, umask, extensions)
    }

    fn read<W: ZeroCopyWriter>(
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
        if is_overlay_inode(inode) || is_overlay_handle(handle) {
            let ovl = self.active_overlay().ok_or_else(ebadf)?;
            return ovl.read(ctx, inode, handle, w, size, offset, lock_owner, flags);
        }
        self.passthrough
            .read(ctx, inode, handle, w, size, offset, lock_owner, flags)
    }

    fn write<R: ZeroCopyReader>(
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
        if is_overlay_inode(inode) || is_overlay_handle(handle) {
            let ovl = self.active_overlay().ok_or_else(ebadf)?;
            return ovl.write(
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
            );
        }
        self.passthrough.write(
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

    fn flush(&self, ctx: Context, inode: u64, handle: u64, lock_owner: u64) -> io::Result<()> {
        if is_overlay_inode(inode) || is_overlay_handle(handle) {
            let ovl = self.active_overlay().ok_or_else(ebadf)?;
            return ovl.flush(ctx, inode, handle, lock_owner);
        }
        self.passthrough.flush(ctx, inode, handle, lock_owner)
    }

    fn fsync(&self, ctx: Context, inode: u64, datasync: bool, handle: u64) -> io::Result<()> {
        if is_overlay_inode(inode) || is_overlay_handle(handle) {
            let ovl = self.active_overlay().ok_or_else(ebadf)?;
            return ovl.fsync(ctx, inode, datasync, handle);
        }
        self.passthrough.fsync(ctx, inode, datasync, handle)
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
        if is_overlay_inode(inode) || is_overlay_handle(handle) {
            let ovl = self.active_overlay().ok_or_else(ebadf)?;
            return ovl.fallocate(ctx, inode, handle, mode, offset, length);
        }
        self.passthrough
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
        if is_overlay_inode(inode) || is_overlay_handle(handle) {
            if let Some(ovl) = self.active_overlay() {
                return ovl.release(ctx, inode, flags, handle, flush, flock_release, lock_owner);
            }
            return Ok(());
        }
        self.passthrough
            .release(ctx, inode, flags, handle, flush, flock_release, lock_owner)
    }

    fn statfs(&self, ctx: Context, inode: u64) -> io::Result<libc::statvfs64> {
        if is_overlay_inode(inode) {
            let ovl = self.active_overlay().ok_or_else(ebadf)?;
            return ovl.statfs(ctx, inode);
        }
        self.passthrough.statfs(ctx, inode)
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
        if is_overlay_inode(inode) {
            let ovl = self.active_overlay().ok_or_else(ebadf)?;
            return ovl.setxattr(ctx, inode, name, value, flags, extra_flags);
        }
        self.passthrough
            .setxattr(ctx, inode, name, value, flags, extra_flags)
    }

    fn getxattr(
        &self,
        ctx: Context,
        inode: u64,
        name: &Name<'_>,
        size: u32,
    ) -> io::Result<GetxattrReply> {
        if is_overlay_inode(inode) {
            let ovl = self.active_overlay().ok_or_else(ebadf)?;
            return ovl.getxattr(ctx, inode, name, size);
        }
        self.passthrough.getxattr(ctx, inode, name, size)
    }

    fn listxattr(&self, ctx: Context, inode: u64, size: u32) -> io::Result<ListxattrReply> {
        if is_overlay_inode(inode) {
            let ovl = self.active_overlay().ok_or_else(ebadf)?;
            return ovl.listxattr(ctx, inode, size);
        }
        self.passthrough.listxattr(ctx, inode, size)
    }

    fn removexattr(&self, ctx: Context, inode: u64, name: &Name<'_>) -> io::Result<()> {
        if is_overlay_inode(inode) {
            let ovl = self.active_overlay().ok_or_else(ebadf)?;
            return ovl.removexattr(ctx, inode, name);
        }
        self.passthrough.removexattr(ctx, inode, name)
    }

    fn opendir(
        &self,
        ctx: Context,
        inode: u64,
        flags: u32,
    ) -> io::Result<(Option<u64>, OpenOptions)> {
        if is_overlay_inode(inode) {
            let ovl = self.active_overlay().ok_or_else(ebadf)?;
            return ovl.opendir(ctx, inode, flags);
        }
        self.passthrough.opendir(ctx, inode, flags)
    }

    fn readdir(
        &self,
        ctx: Context,
        inode: u64,
        handle: u64,
        size: u32,
        offset: u64,
    ) -> io::Result<SandswapDirIter> {
        if is_overlay_inode(inode) || is_overlay_handle(handle) {
            let ovl = self.active_overlay().ok_or_else(ebadf)?;
            return ovl
                .readdir(ctx, inode, handle, size, offset)
                .map(SandswapDirIter::Overlay);
        }
        self.passthrough
            .readdir(ctx, inode, handle, size, offset)
            .map(SandswapDirIter::Passthrough)
    }

    fn fsyncdir(&self, ctx: Context, inode: u64, datasync: bool, handle: u64) -> io::Result<()> {
        if is_overlay_inode(inode) || is_overlay_handle(handle) {
            let ovl = self.active_overlay().ok_or_else(ebadf)?;
            return ovl.fsyncdir(ctx, inode, datasync, handle);
        }
        self.passthrough.fsyncdir(ctx, inode, datasync, handle)
    }

    fn releasedir(&self, ctx: Context, inode: u64, flags: u32, handle: u64) -> io::Result<()> {
        if is_overlay_inode(inode) || is_overlay_handle(handle) {
            if let Some(ovl) = self.active_overlay() {
                return ovl.releasedir(ctx, inode, flags, handle);
            }
            return Ok(());
        }
        self.passthrough.releasedir(ctx, inode, flags, handle)
    }

    fn setupmapping<T: FsCacheReqHandler>(
        &self,
        ctx: Context,
        inode: u64,
        handle: u64,
        foffset: u64,
        len: u64,
        flags: u64,
        moffset: u64,
        vu_req: &mut T,
    ) -> io::Result<()> {
        if is_overlay_inode(inode) || is_overlay_handle(handle) {
            return Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP));
        }
        self.passthrough
            .setupmapping(ctx, inode, handle, foffset, len, flags, moffset, vu_req)
    }

    fn removemapping<T: FsCacheReqHandler>(
        &self,
        ctx: Context,
        requests: Vec<RemovemappingOne>,
        vu_req: &mut T,
    ) -> io::Result<()> {
        self.passthrough.removemapping(ctx, requests, vu_req)
    }

    fn access(&self, ctx: Context, inode: u64, mask: u32) -> io::Result<()> {
        if is_overlay_inode(inode) {
            let ovl = self.active_overlay().ok_or_else(ebadf)?;
            return ovl.access(ctx, inode, mask);
        }
        self.passthrough.access(ctx, inode, mask)
    }

    fn lseek(
        &self,
        ctx: Context,
        inode: u64,
        handle: u64,
        offset: u64,
        whence: u32,
    ) -> io::Result<u64> {
        if is_overlay_inode(inode) || is_overlay_handle(handle) {
            let ovl = self.active_overlay().ok_or_else(ebadf)?;
            return ovl.lseek(ctx, inode, handle, offset, whence);
        }
        self.passthrough.lseek(ctx, inode, handle, offset, whence)
    }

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
        let in_ovl = is_overlay_inode(inode_in) || is_overlay_handle(handle_in);
        let out_ovl = is_overlay_inode(inode_out) || is_overlay_handle(handle_out);
        match (in_ovl, out_ovl) {
            (true, true) => {
                let ovl = self.active_overlay().ok_or_else(ebadf)?;
                ovl.copyfilerange(
                    ctx, inode_in, handle_in, offset_in, inode_out, handle_out, offset_out, len,
                    flags,
                )
            }
            (false, false) => self.passthrough.copyfilerange(
                ctx, inode_in, handle_in, offset_in, inode_out, handle_out, offset_out, len, flags,
            ),
            _ => Err(io::Error::from_raw_os_error(libc::EXDEV)),
        }
    }

    fn syncfs(&self, ctx: Context, inode: u64) -> io::Result<()> {
        if is_overlay_inode(inode) {
            return Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP));
        }
        self.passthrough.syncfs(ctx, inode)
    }

    fn get_root_ino(&self) -> io::Result<u64> {
        self.passthrough.get_root_ino()
    }
}

impl SerializableFileSystem for SandswapFs {
    fn prepare_serialization(&self, cancel: Arc<AtomicBool>) -> io::Result<()> {
        if self.active_overlay().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "live migration not supported while overlay-rw is attached",
            ));
        }
        self.passthrough.prepare_serialization(cancel)
    }

    fn serialize(&self, state_pipe: File) -> io::Result<()> {
        if self.active_overlay().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "live migration not supported while overlay-rw is attached",
            ));
        }
        self.passthrough.serialize(state_pipe)
    }

    fn deserialize_and_apply(&self, state_pipe: File) -> io::Result<()> {
        self.passthrough.deserialize_and_apply(state_pipe)
    }

    fn serialize_data(&self) -> io::Result<Vec<u8>> {
        if self.active_overlay().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "live migration not supported while overlay-rw is attached",
            ));
        }
        self.passthrough.serialize_data()
    }

    fn deserialize_and_apply_data(&self, serialized: &Vec<u8>) -> io::Result<()> {
        self.passthrough.deserialize_and_apply_data(serialized)
    }
}
