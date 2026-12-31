// Copyright 2026 Chaoyi Huang. All rights reserved.
//
// SPDX-License-Identifier: BUSL-1.1
//
// Use of this software is governed by the Business Source License
// included in the LICENSE file at the root of this repository.
//
// As of the Change Date specified in that file, in accordance with
// the Business Source License, use of this software will be governed
// by the Apache License, Version 2.0.

//! Lazy home.img mount through a direct autofs trigger.
//!
//! Every exec chdir's into /workspace, so workspace.img must be mounted
//! before the command starts. Most commands never touch /home/agent; paying
//! a second ext4 mount for them is pure cold-path latency. home.img is
//! therefore pre-opened at attach and mounted only when an agent process
//! first walks into /home/agent.
//!
//! The trigger is a direct autofs mount over the home target. The warden's
//! own process group is the autofs daemon group (kernel oz-mode), while
//! agent execs are setsid children in a different process group, so an
//! agent lookup sends a missing-direct packet to the daemon thread. The
//! daemon mounts the pre-opened home.img with the same loop+ext4 path as
//! workspace.img, replies READY, and the kernel retries the lookup into the
//! newly stacked ext4 mount. A failed mount replies FAIL; the agent sees an
//! error and the unmount barrier still tears the autofs stack down.
//!
//! Teardown: stop the daemon (which closes the autofs mount ioctl fd so the
//! mount is not pinned busy), sync images, detach the ext4 layer if mounted,
//! then detach the autofs layer. No host-side mount or block device is
//! involved; guest loop devices still die with the VM.

use anyhow::{anyhow, Context, Result};
use nix::mount::MsFlags;
use slog::{debug, Logger};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

const AUTOFS_IOCTL: u64 = 0x93;
const AUTOFS_DEV_IOCTL_OPENMOUNT_CMD: u64 = 0x74;
const AUTOFS_DEV_IOCTL_READY_CMD: u64 = 0x76;
const AUTOFS_DEV_IOCTL_FAIL_CMD: u64 = 0x77;
const AUTOFS_DEV_IOCTL_SIZE: u32 = 24;
const AUTOFS_PROTO_V5: i32 = 5;
const AUTOFS_PTYPE_MISSING_DIRECT: i32 = 5;

fn autofs_ioctl(dev_fd: RawFd, request: u64, ptr: *mut libc::c_void) -> libc::c_long {
    // Use the raw syscall: musl's libc::ioctl request parameter is c_int,
    // while the encoded _IOWR value is unsigned 32-bit (bit 31 set).
    unsafe {
        libc::syscall(
            libc::SYS_ioctl,
            dev_fd,
            request as libc::c_ulong,
            ptr,
        ) as libc::c_long
    }
}

/// Linux `_IOWR(AUTOFS_IOCTL, cmd, struct autofs_dev_ioctl)` (size 24).
const fn autofs_iowr(cmd: u64) -> u64 {
    ((3u64 << 30) | ((AUTOFS_DEV_IOCTL_SIZE as u64) << 16) | (AUTOFS_IOCTL << 8) | cmd) as u64
}
const AUTOFS_DEV_IOCTL_OPENMOUNT: u64 = autofs_iowr(AUTOFS_DEV_IOCTL_OPENMOUNT_CMD);
const AUTOFS_DEV_IOCTL_READY: u64 = autofs_iowr(AUTOFS_DEV_IOCTL_READY_CMD);
const AUTOFS_DEV_IOCTL_FAIL: u64 = autofs_iowr(AUTOFS_DEV_IOCTL_FAIL_CMD);

/// Wire layout of `struct autofs_dev_ioctl` header (flexible `path[]`
/// follows at offset 24). `arg0`/`arg1` overlay the anonymous union.
#[repr(C)]
#[derive(Default, Clone, Copy)]
struct AutofsDevIoctl {
    ver_major: u32,
    ver_minor: u32,
    size: u32,
    ioctlfd: i32,
    arg0: u32,
    arg1: i32,
}

#[repr(C)]
struct AutofsOpenMount {
    hdr: AutofsDevIoctl,
    path: [u8; 256],
}

struct LazyHome {
    stop_tx: File,
    thread: Option<std::thread::JoinHandle<()>>,
    mounted: Arc<AtomicBool>,
    target: String,
}

/// Result of stopping a lazy home daemon, used to pick the unmount stack
/// depth (ext4 over autofs, or autofs only).
pub(crate) struct StoppedLazyHome {
    pub(crate) target: String,
    pub(crate) mounted: bool,
}

lazy_static::lazy_static! {
    static ref LAZY_HOME: Mutex<Option<LazyHome>> = Mutex::new(None);
}

fn pipe_cloexec() -> Result<(File, File)> {
    let mut fds = [0 as RawFd; 2];
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("pipe2");
    }
    let read = unsafe { File::from_raw_fd(fds[0]) };
    let write = unsafe { File::from_raw_fd(fds[1]) };
    Ok((read, write))
}

/// Open `/dev/autofs` and obtain the ioctl fd for the autofs mount at
/// `target`. Mirrors AUTOFS_DEV_IOCTL_OPENMOUNT (path-sized struct).
fn open_mount_fd(dev: &File, target: &str) -> Result<File> {
    let st = std::fs::metadata(target)
        .with_context(|| format!("stat autofs mountpoint {}", target))?;
    let path_bytes = target.as_bytes();
    if path_bytes.len() + 1 > 256 {
        return Err(anyhow!("autofs mountpoint path too long: {}", target));
    }
    let mut buf = AutofsOpenMount {
        hdr: AutofsDevIoctl {
            ver_major: 1,
            ver_minor: 1,
            size: AUTOFS_DEV_IOCTL_SIZE + path_bytes.len() as u32 + 1,
            ioctlfd: -1,
            arg0: st.dev() as u32,
            arg1: 0,
        },
        path: [0u8; 256],
    };
    buf.path[..path_bytes.len()].copy_from_slice(path_bytes);
    let rc = autofs_ioctl(
        dev.as_raw_fd(),
        AUTOFS_DEV_IOCTL_OPENMOUNT,
        &mut buf as *mut AutofsOpenMount as *mut libc::c_void,
    );
    if rc < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("AUTOFS_DEV_IOCTL_OPENMOUNT {}", target));
    }
    if buf.hdr.ioctlfd < 0 {
        return Err(anyhow!("AUTOFS_DEV_IOCTL_OPENMOUNT returned no ioctlfd"));
    }
    Ok(unsafe { File::from_raw_fd(buf.hdr.ioctlfd) })
}

fn reply(dev: &File, mfd: &File, request: u64, token: u32, status: i32) {
    let mut hdr = AutofsDevIoctl {
        ver_major: 1,
        ver_minor: 1,
        size: AUTOFS_DEV_IOCTL_SIZE,
        ioctlfd: mfd.as_raw_fd(),
        arg0: token,
        arg1: status,
    };
    let _ = autofs_ioctl(
        dev.as_raw_fd(),
        request,
        &mut hdr as *mut AutofsDevIoctl as *mut libc::c_void,
    );
}

fn daemon_loop(
    packet_r: File,
    stop_r: File,
    dev: File,
    mfd: File,
    image: File,
    target: String,
    logger: Logger,
    mounted: Arc<AtomicBool>,
) {
    let packet_fd = packet_r.as_raw_fd();
    let stop_fd = stop_r.as_raw_fd();
    let mut buf = [0u8; 1024];
    loop {
        let mut pfds = [
            libc::pollfd {
                fd: stop_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: packet_fd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if pfds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            break;
        }
        if pfds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) == 0 {
            continue;
        }
        let n = unsafe {
            libc::read(
                packet_fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
            )
        };
        if n <= 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted
                || err.kind() == std::io::ErrorKind::WouldBlock
            {
                continue;
            }
            break;
        }
        if n < 12 {
            continue;
        }
        let proto = i32::from_ne_bytes(buf[0..4].try_into().unwrap());
        let ptype = i32::from_ne_bytes(buf[4..8].try_into().unwrap());
        if proto != AUTOFS_PROTO_V5 || ptype != AUTOFS_PTYPE_MISSING_DIRECT {
            continue;
        }
        let token = u32::from_ne_bytes(buf[8..12].try_into().unwrap());
        let t0 = Instant::now();
        match super::workspace::mount_image_from_file(&image, "home.img", &target, &logger, t0, 0)
        {
            Ok(()) => {
                mounted.store(true, Ordering::SeqCst);
                reply(&dev, &mfd, AUTOFS_DEV_IOCTL_READY, token, 0);
            }
            Err(e) => {
                debug!(logger, "lazy home mount failed: {:#}", e);
                reply(&dev, &mfd, AUTOFS_DEV_IOCTL_FAIL, token, libc::EIO);
            }
        }
    }
    // Dropping dev/mfd releases the autofs mount ioctl reference; the
    // caller unmounts the autofs stack only after joining this thread.
}

/// If `home.img` exists, mount a direct autofs trigger at `/home/agent`
/// and start the daemon that mounts it on first access. Returns Ok(false)
/// when the image is absent (caller keeps the directory-bind fallback).
pub(crate) fn start(alias: &str, mount_point: &str, logger: &Logger) -> Result<bool> {
    if LAZY_HOME.lock().unwrap().is_some() {
        return Err(anyhow!("lazy home already active"));
    }
    let image_path = format!("{}/{}/home.img", super::workspace::VIRTIOFS_MOUNT_POINT, alias);
    let image = match OpenOptions::new().read(true).write(true).open(&image_path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e).with_context(|| format!("open image {}", image_path)),
    };
    let target = format!("{}/home/agent", mount_point);
    // Kernel PID 1 can start with process-group id 0; autofs rejects
    // pgrp=0. Put the warden in its own session/group once so the daemon
    // group is valid and distinct from agent execs (which call setsid).
    let mut pgrp = unsafe { libc::getpgrp() };
    if pgrp <= 0 {
        if unsafe { libc::setsid() } < 0 {
            return Err(std::io::Error::last_os_error()).context("setsid for lazy home pgrp");
        }
        pgrp = unsafe { libc::getpgrp() };
        if pgrp <= 0 {
            return Err(anyhow!("warden process group unavailable"));
        }
    }
    let (packet_r, packet_w) = pipe_cloexec()?;
    let (stop_r, stop_tx) = pipe_cloexec()?;
    let opts = format!(
        "fd={},pgrp={},minproto=5,maxproto=5,direct",
        packet_w.as_raw_fd(),
        pgrp
    );
    nix::mount::mount(
        Some("autofs"),
        target.as_str(),
        Some("autofs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
        Some(opts.as_str()),
    )
    .with_context(|| format!("mount autofs trigger on {}", target))?;
    // Kernel holds its own reference to the pipe write end.
    drop(packet_w);

    let cleanup = || {
        let _ = nix::mount::umount(target.as_str());
    };
    let dev = match OpenOptions::new().read(true).open("/dev/autofs") {
        Ok(f) => f,
        Err(e) => {
            cleanup();
            return Err(e).context("open /dev/autofs");
        }
    };
    let mfd = match open_mount_fd(&dev, &target) {
        Ok(f) => f,
        Err(e) => {
            cleanup();
            return Err(e);
        }
    };
    let mounted = Arc::new(AtomicBool::new(false));
    let thread_mounted = mounted.clone();
    let thread_target = target.clone();
    let thread_logger = logger.clone();
    let thread = match std::thread::Builder::new()
        .name("lazy-home".into())
        .spawn(move || {
            daemon_loop(
                packet_r,
                stop_r,
                dev,
                mfd,
                image,
                thread_target,
                thread_logger,
                thread_mounted,
            )
        }) {
        Ok(h) => h,
        Err(e) => {
            cleanup();
            return Err(e).context("spawn lazy home daemon");
        }
    };
    *LAZY_HOME.lock().unwrap() = Some(LazyHome {
        stop_tx,
        thread: Some(thread),
        mounted,
        target,
    });
    debug!(logger, "lazy home trigger armed at {}/home/agent", mount_point);
    Ok(true)
}

/// Stop the lazy home daemon and return whether its ext4 layer was mounted.
/// Must run after the process sweep and before syncfs/unmount. Joining the
/// thread guarantees its autofs ioctl fd is closed before umount.
pub(crate) fn stop_and_join(logger: &Logger) -> Result<Option<StoppedLazyHome>> {
    let state = LAZY_HOME.lock().unwrap().take();
    let Some(mut state) = state else {
        return Ok(None);
    };
    let _ = state.stop_tx.write_all(&[1]);
    let target = state.target.clone();
    let mounted = state.mounted.load(Ordering::SeqCst);
    if let Some(handle) = state.thread.take() {
        if handle.join().is_err() {
            return Err(anyhow!("lazy home daemon panicked"));
        }
    }
    debug!(logger, "lazy home stopped: target={} mounted={}", target, mounted);
    Ok(Some(StoppedLazyHome { target, mounted }))
}

/// Unmount `layers` stacked mounts at `target` (autofs only: 1; ext4 over
/// autofs: 2), failing closed on a real umount error.
pub(crate) fn unmount_stack(
    target: &str,
    layers: usize,
    logger: &Logger,
    mounts: &mut super::hardening::MountSet,
) -> Result<()> {
    for i in 0..layers {
        match nix::mount::umount(target) {
            Ok(()) => {}
            Err(nix::errno::Errno::EINVAL) | Err(nix::errno::Errno::ENOENT) => {}
            Err(e) => {
                return Err(anyhow!(
                    "umount lazy home layer {}/{} at {} failed: {}",
                    i + 1,
                    layers,
                    target,
                    e
                ));
            }
        }
    }
    mounts.remove(target);
    debug!(logger, "lazy home unmounted {} layer(s) at {}", layers, target);
    Ok(())
}
