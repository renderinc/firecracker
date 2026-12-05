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

mod http;
mod mem;
mod mmio;
mod virtq;
mod vsock;

use http::App;
use mem::Mem;
use mmio::{Bump, Device};
use serde::{Deserialize, Serialize};
use vsock::Vsock;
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

#[derive(Debug, Serialize, Deserialize)]
struct Guest {
    bump: Bump,
    vsock: Option<Vsock>,
    app: App,
}

const STATE_MAGIC: u64 = u64::from_le_bytes(*b"NOKVMST1");
// Guest RAM the stand-in owns: saved state first, then queues and buffers. It sits mid-RAM
// because the kernel loads low and an initrd loads at the top.
const AREA: u64 = 8 << 20;
const STATE_MAX: u64 = 1 << 20;

fn area_base(mem: &Mem) -> u64 {
    (mem.low_ram_end() / 2) & !((2 << 20) - 1)
}

fn load(mem: &Mem, base: u64) -> Option<Guest> {
    if mem.u64(base) != STATE_MAGIC {
        return None;
    }
    let len = u64::from(mem.u32(base + 8)).min(STATE_MAX - 12);
    serde_json::from_slice(&mem.read_vec(base + 12, len as usize)).ok()
}

fn save(mem: &Mem, base: u64, g: &Guest) {
    match serde_json::to_vec(g) {
        Ok(b) if (b.len() as u64) <= STATE_MAX - 12 => {
            mem.write(base + 12, &b);
            mem.set_u32(base + 8, b.len() as u32);
            mem.set_u64(base, STATE_MAGIC);
        }
        _ => log::error!("nokvm guest: state does not fit in {STATE_MAX} bytes"),
    }
}

fn boot(ctx: &Ctx, mem: &Mem, base: u64) -> mmio::Io<Guest> {
    let mut bump = Bump { next: base + STATE_MAX, end: base + AREA };
    let mut vsock = None;
    for slot in mmio::parse_slots(&mmio::read_cmdline(mem)) {
        let id = Device::probe(ctx, slot)?;
        if id == vsock::DEVICE_ID && vsock.is_none() {
            if let Some(dev) = Device::init(ctx, mem, &mut bump, slot, id, vsock::FEATURES)? {
                vsock = Vsock::new(ctx, mem, &mut bump, dev, vec![http::PORT])?;
            }
        }
    }
    log::info!("nokvm guest: booted, vsock {}", if vsock.is_some() { "up" } else { "absent" });
    Ok(Guest { bump, vsock, app: App::default() })
}

fn now_ms() -> u64 {
    u64::try_from(crate::vm::realtime_ns() / 1_000_000).unwrap_or(0)
}

fn run(ctx: Ctx) {
    if ctx.go().is_err() {
        return;
    }
    let mem = Mem::new(lock(&ctx.shared.regions).clone());
    let base = area_base(&mem);
    let mut g = match load(&mem, base) {
        Some(g) => g,
        None => match boot(&ctx, &mem, base) {
            Ok(g) => g,
            Err(Gone) => return,
        },
    };
    // Invariant: state is saved before every yield, and MMIO happens only while
    // nothing has changed since the last save, so a snapshot always sees both agree.
    save(&mem, base, &g);
    loop {
        let fired = ctx.wait(Duration::from_millis(100));
        if let Some(v) = g.vsock.as_mut() {
            if fired.contains(&v.dev.irq) && v.dev.ack_interrupt(&ctx).is_err() {
                return;
            }
            let ev = v.service(&ctx, &mem);
            g.app.resets += u64::from(ev.resets);
            for i in ev.readable {
                if let Some((method, path, body)) = http::parse(&v.conns[i].inbuf) {
                    let resp = http::handle(&mut g.app, &method, &path, &body, now_ms());
                    v.conns[i].inbuf.clear();
                    v.write(&ctx, &mem, i, &resp, true);
                }
            }
        }
        save(&mem, base, &g);
        if ctx.stop_requested() && ctx.park().is_err() {
            return;
        }
    }
}
