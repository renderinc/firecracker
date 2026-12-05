// Copyright 2026 Render Services, Inc.
// SPDX-License-Identifier: Apache-2.0

//! The driver side of virtio-mmio: finding devices on the cmdline and bringing them up.

use serde::{Deserialize, Serialize};

use super::mem::Mem;
use super::virtq::Queue;
use super::{Ctx, Gone};
use crate::vm::lock;

const CMDLINE_ADDR: u64 = 0x20000;
const CMDLINE_MAX: usize = 2048;

const MAGIC: u64 = 0x00;
const DEVICE_ID: u64 = 0x08;
const DEVICE_FEATURES: u64 = 0x10;
const DEVICE_FEATURES_SEL: u64 = 0x14;
const DRIVER_FEATURES: u64 = 0x20;
const DRIVER_FEATURES_SEL: u64 = 0x24;
const QUEUE_SEL: u64 = 0x30;
const QUEUE_NUM_MAX: u64 = 0x34;
const QUEUE_NUM: u64 = 0x38;
const QUEUE_READY: u64 = 0x44;
const QUEUE_NOTIFY: u64 = 0x50;
const INTERRUPT_STATUS: u64 = 0x60;
const INTERRUPT_ACK: u64 = 0x64;
const STATUS: u64 = 0x70;
const QUEUE_DESC: u64 = 0x80;
const QUEUE_AVAIL: u64 = 0x90;
const QUEUE_USED: u64 = 0xa0;
pub(crate) const CONFIG: u64 = 0x100;

const S_ACK: u64 = 1;
const S_DRIVER: u64 = 2;
const S_DRIVER_OK: u64 = 4;
const S_FEATURES_OK: u64 = 8;

const MMIO_MAGIC: u64 = 0x7472_6976; // "virt"
const MAX_QUEUE: u16 = 256;

pub(crate) const F_VERSION_1: u64 = 1 << 32;

/// Hands out guest memory from a range nothing else uses. Lives in the saved state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Bump {
    pub next: u64,
    pub end: u64,
}

impl Bump {
    pub(crate) fn alloc(&mut self, len: u64, align: u64) -> Option<u64> {
        let addr = self.next.checked_add(align - 1)? & !(align - 1);
        let end = addr.checked_add(len)?;
        if end > self.end {
            return None;
        }
        self.next = end;
        Some(addr)
    }
}

/// A device as named on the cmdline: `virtio_mmio.device=<size>@<base>:<irq>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Slot {
    pub base: u64,
    pub irq: u32,
}

pub(crate) fn read_cmdline(mem: &Mem) -> String {
    let raw = mem.read_vec(CMDLINE_ADDR, CMDLINE_MAX);
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

pub(crate) fn parse_slots(cmdline: &str) -> Vec<Slot> {
    cmdline
        .split_whitespace()
        .filter_map(|tok| tok.strip_prefix("virtio_mmio.device="))
        .filter_map(|spec| {
            let (_, rest) = spec.split_once('@')?;
            let (base, irq) = rest.split_once(':')?;
            let base = u64::from_str_radix(base.trim_start_matches("0x"), 16).ok()?;
            Some(Slot { base, irq: irq.parse().ok()? })
        })
        .collect()
}

/// A device after setup. Lives in the saved state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Device {
    pub base: u64,
    pub irq: u32,
    pub id: u32,
    pub features: u64,
    pub queues: Vec<Queue>,
}

pub(crate) type Io<T> = std::result::Result<T, Gone>;

impl Device {
    fn rd(ctx: &Ctx, base: u64, off: u64) -> Io<u32> {
        Ok(ctx.mmio_read(base + off, 4)? as u32)
    }

    fn wr(ctx: &Ctx, base: u64, off: u64, v: u64) -> Io<()> {
        ctx.mmio_write(base + off, v & 0xffff_ffff, 4)
    }

    /// The device id at a slot, or 0 if nothing answers there.
    pub(crate) fn probe(ctx: &Ctx, slot: Slot) -> Io<u32> {
        if u64::from(Self::rd(ctx, slot.base, MAGIC)?) != MMIO_MAGIC {
            return Ok(0);
        }
        Self::rd(ctx, slot.base, DEVICE_ID)
    }

    /// Runs the virtio init sequence, accepting `want & offered`, and sets up every queue.
    pub(crate) fn init(ctx: &Ctx, mem: &Mem, bump: &mut Bump, slot: Slot, id: u32, want: u64) -> Io<Option<Self>> {
        let b = slot.base;
        Self::wr(ctx, b, STATUS, 0)?;
        Self::wr(ctx, b, STATUS, S_ACK)?;
        Self::wr(ctx, b, STATUS, S_ACK | S_DRIVER)?;
        let mut offered = 0u64;
        for sel in 0..2u64 {
            Self::wr(ctx, b, DEVICE_FEATURES_SEL, sel)?;
            offered |= u64::from(Self::rd(ctx, b, DEVICE_FEATURES)?) << (32 * sel);
        }
        let features = offered & want;
        for sel in 0..2u64 {
            Self::wr(ctx, b, DRIVER_FEATURES_SEL, sel)?;
            Self::wr(ctx, b, DRIVER_FEATURES, features >> (32 * sel))?;
        }
        Self::wr(ctx, b, STATUS, S_ACK | S_DRIVER | S_FEATURES_OK)?;
        if u64::from(Self::rd(ctx, b, STATUS)?) & S_FEATURES_OK == 0 {
            log::warn!("nokvm guest: device {id} at {b:#x} refused features {features:#x}");
            return Ok(None);
        }
        let mut queues = Vec::new();
        for index in 0..16u16 {
            Self::wr(ctx, b, QUEUE_SEL, u64::from(index))?;
            let max = Self::rd(ctx, b, QUEUE_NUM_MAX)? as u16;
            if max == 0 {
                break;
            }
            let size = max.min(MAX_QUEUE);
            let (Some(desc), Some(avail), Some(used)) = (
                bump.alloc(Queue::desc_bytes(size), 16),
                bump.alloc(Queue::avail_bytes(size), 2),
                bump.alloc(Queue::used_bytes(size), 4),
            ) else {
                log::warn!("nokvm guest: out of guest memory for queues");
                return Ok(None);
            };
            let q = Queue::new(index, size, desc, avail, used, mem);
            Self::wr(ctx, b, QUEUE_NUM, u64::from(size))?;
            for (off, addr) in [(QUEUE_DESC, desc), (QUEUE_AVAIL, avail), (QUEUE_USED, used)] {
                Self::wr(ctx, b, off, addr)?;
                Self::wr(ctx, b, off + 4, addr >> 32)?;
            }
            Self::wr(ctx, b, QUEUE_READY, 1)?;
            queues.push(q);
        }
        Self::wr(ctx, b, STATUS, S_ACK | S_DRIVER | S_FEATURES_OK | S_DRIVER_OK)?;
        Ok(Some(Device { base: b, irq: slot.irq, id, features, queues }))
    }

    /// Reads and acks the interrupt status, as a guest's interrupt handler does.
    pub(crate) fn ack_interrupt(&self, ctx: &Ctx) -> Io<u32> {
        let status = Self::rd(ctx, self.base, INTERRUPT_STATUS)?;
        if status != 0 {
            Self::wr(ctx, self.base, INTERRUPT_ACK, u64::from(status))?;
        }
        Ok(status)
    }

    pub(crate) fn config_u32(&self, ctx: &Ctx, off: u64) -> Io<u32> {
        Self::rd(ctx, self.base, CONFIG + off)
    }

    pub(crate) fn config_u64(&self, ctx: &Ctx, off: u64) -> Io<u64> {
        let lo = u64::from(self.config_u32(ctx, off)?);
        let hi = u64::from(self.config_u32(ctx, off + 4)?);
        Ok(lo | hi << 32)
    }

    /// Tells the device a queue has new buffers. Firecracker takes this through the
    /// ioeventfd it registered, not the MMIO bus, so the guest signals that directly.
    pub(crate) fn notify(&self, ctx: &Ctx, queue: u16) {
        let addr = self.base + QUEUE_NOTIFY;
        for ev in lock(&ctx.shared.ioevents).iter() {
            if ev.addr == addr && ev.datamatch.is_none_or(|d| d == u64::from(queue)) {
                let _ = ev.fd.write(1);
                return;
            }
        }
        log::warn!("nokvm guest: no ioeventfd for queue {queue} at {addr:#x}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_slots() {
        let cmdline = "console=ttyS0 reboot=k virtio_mmio.device=4K@0xd0000000:5 \
                       root=/dev/vda virtio_mmio.device=4K@0xd0001000:6 virtio_mmio.device=bad";
        assert_eq!(
            parse_slots(cmdline),
            vec![Slot { base: 0xd000_0000, irq: 5 }, Slot { base: 0xd000_1000, irq: 6 }]
        );
    }

    #[test]
    fn test_bump() {
        let mut b = Bump { next: 0x1001, end: 0x2000 };
        assert_eq!(b.alloc(0x10, 0x10), Some(0x1010));
        assert_eq!(b.alloc(0x1000, 1), None);
        assert_eq!(b.next, 0x1020, "a failed alloc takes nothing");
    }
}
