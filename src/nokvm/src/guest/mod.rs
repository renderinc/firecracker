// Copyright 2026 Render Services, Inc.
// SPDX-License-Identifier: Apache-2.0

//! The built-in guest that stands in for a guest kernel.
//!
//! It runs on its own thread as a coroutine of vCPU 0: it only runs while vCPU 0
//! is inside `run()`, and hands control back for every MMIO access and whenever
//! Firecracker kicks the vCPU. So, like a real guest, it never touches memory or
//! devices while the VM is paused.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use vmm_sys_util::eventfd::{EFD_NONBLOCK, EventFd};

use crate::vm::{VmShared, lock};
use crate::{Result, errno};

/// Why the guest handed control back to vCPU 0.
#[derive(Debug)]
pub(crate) enum Exit {
    MmioRead { addr: u64, len: usize },
    MmioWrite { addr: u64, data: [u8; 8], len: usize },
    /// Stopped at vCPU 0's request; the VM can be paused now.
    Parked,
}

/// vCPU 0's side of the coroutine.
#[derive(Debug)]
pub(crate) struct Engine {
    to_guest: Mutex<Sender<[u8; 8]>>,
    from_guest: Mutex<Receiver<Exit>>,
    stop: Arc<AtomicBool>,
    wake: EventFd,
}

impl Engine {
    pub(crate) fn start(shared: Arc<VmShared>) -> Result<Arc<Engine>> {
        let (to_guest, guest_rx) = channel();
        let (guest_tx, from_guest) = channel();
        let stop = Arc::new(AtomicBool::new(false));
        let Ok(wake) = EventFd::new(EFD_NONBLOCK) else {
            return errno(libc::EMFILE);
        };
        let Ok(guest_wake) = wake.try_clone() else {
            return errno(libc::EMFILE);
        };
        let ctx = Ctx {
            tx: guest_tx,
            rx: guest_rx,
            stop: stop.clone(),
            wake: guest_wake,
            shared,
        };
        let spawned = std::thread::Builder::new()
            .name("fc_nokvm_guest".into())
            .spawn(move || run(ctx));
        if spawned.is_err() {
            return errno(libc::EAGAIN);
        }
        Ok(Arc::new(Engine {
            to_guest: Mutex::new(to_guest),
            from_guest: Mutex::new(from_guest),
            stop,
            wake,
        }))
    }

    /// Lets the guest continue, with the data of its last MMIO read.
    pub(crate) fn resume(&self, mmio_data: [u8; 8]) {
        self.stop.store(false, Ordering::SeqCst);
        let _ = lock(&self.to_guest).send(mmio_data);
    }

    pub(crate) fn next_exit(&self, timeout: Duration) -> Option<Exit> {
        lock(&self.from_guest).recv_timeout(timeout).ok()
    }

    /// Asks the guest to park at its next yield point.
    pub(crate) fn request_stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = self.wake.write(1);
    }
}

/// The vCPU side went away; the guest thread ends.
#[derive(Debug)]
pub(crate) struct Gone;

/// The guest's side of the coroutine.
#[derive(Debug)]
pub(crate) struct Ctx {
    tx: Sender<Exit>,
    rx: Receiver<[u8; 8]>,
    stop: Arc<AtomicBool>,
    wake: EventFd,
    pub(crate) shared: Arc<VmShared>,
}

impl Ctx {
    fn go(&self) -> std::result::Result<[u8; 8], Gone> {
        self.rx.recv().map_err(|_| Gone)
    }

    fn exit(&self, exit: Exit) -> std::result::Result<[u8; 8], Gone> {
        self.tx.send(exit).map_err(|_| Gone)?;
        self.go()
    }

    pub(crate) fn mmio_read(&self, addr: u64, len: usize) -> std::result::Result<u64, Gone> {
        let data = self.exit(Exit::MmioRead { addr, len })?;
        Ok(u64::from_le_bytes(data))
    }

    pub(crate) fn mmio_write(&self, addr: u64, val: u64, len: usize) -> std::result::Result<(), Gone> {
        self.exit(Exit::MmioWrite {
            addr,
            data: val.to_le_bytes(),
            len,
        })
        .map(|_| ())
    }

    pub(crate) fn stop_requested(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// Parks until vCPU 0 runs again. Callers save their state first.
    pub(crate) fn park(&self) -> std::result::Result<(), Gone> {
        self.exit(Exit::Parked).map(|_| ())
    }

    /// Waits up to `timeout` for an interrupt or a stop request; returns the GSIs that fired.
    pub(crate) fn wait(&self, timeout: Duration) -> Vec<u32> {
        let irqfds: Vec<(u32, i32)> = lock(&self.shared.irqfds)
            .iter()
            .map(|(gsi, fd)| (*gsi, std::os::fd::AsRawFd::as_raw_fd(fd)))
            .collect();
        let mut fds = vec![libc::pollfd {
            fd: std::os::fd::AsRawFd::as_raw_fd(&self.wake),
            events: libc::POLLIN,
            revents: 0,
        }];
        fds.extend(irqfds.iter().map(|(_, fd)| libc::pollfd {
            fd: *fd,
            events: libc::POLLIN,
            revents: 0,
        }));
        let ms = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
        // SAFETY: fds is a valid array of pollfd of the given length.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, ms) };
        if n <= 0 {
            return Vec::new();
        }
        if fds[0].revents != 0 {
            let _ = self.wake.read();
        }
        let mut fired = Vec::new();
        for (pfd, (gsi, _)) in fds[1..].iter().zip(&irqfds) {
            if pfd.revents != 0 {
                // Drain the eventfd; the count doesn't matter.
                let mut buf = [0u8; 8];
                // SAFETY: reads 8 bytes into buf from a nonblocking-safe eventfd we polled readable.
                unsafe { libc::read(pfd.fd, buf.as_mut_ptr().cast(), 8) };
                fired.push(*gsi);
            }
        }
        fired
    }
}

fn run(ctx: Ctx) {
    if ctx.go().is_err() {
        return;
    }
    loop {
        ctx.wait(Duration::from_millis(100));
        if ctx.stop_requested() && ctx.park().is_err() {
            return;
        }
    }
}
