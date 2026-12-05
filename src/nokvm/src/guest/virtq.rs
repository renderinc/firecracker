// Copyright 2026 Render Services, Inc.
// SPDX-License-Identifier: Apache-2.0

//! The driver side of a split virtqueue.

use serde::{Deserialize, Serialize};

use super::mem::Mem;

const DESC_F_NEXT: u16 = 1;
const DESC_F_WRITE: u16 = 2;

/// One buffer of a chain: guest address, length, and whether the device writes it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Buf {
    pub addr: u64,
    pub len: u32,
    pub writable: bool,
}

/// A queue's layout and the driver's progress through it. Lives in the saved state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Queue {
    pub index: u16,
    pub size: u16,
    pub desc: u64,
    pub avail: u64,
    pub used: u64,
    next_avail: u16,
    last_used: u16,
    free: Vec<u16>,
}

impl Queue {
    pub(crate) fn desc_bytes(size: u16) -> u64 {
        16 * u64::from(size)
    }

    pub(crate) fn avail_bytes(size: u16) -> u64 {
        6 + 2 * u64::from(size)
    }

    pub(crate) fn used_bytes(size: u16) -> u64 {
        6 + 8 * u64::from(size)
    }

    pub(crate) fn new(index: u16, size: u16, desc: u64, avail: u64, used: u64, mem: &Mem) -> Self {
        mem.fill(desc, Self::desc_bytes(size) as usize, 0);
        mem.fill(avail, Self::avail_bytes(size) as usize, 0);
        mem.fill(used, Self::used_bytes(size) as usize, 0);
        Queue {
            index,
            size,
            desc,
            avail,
            used,
            next_avail: 0,
            last_used: 0,
            free: (0..size).rev().collect(),
        }
    }

    pub(crate) fn free_count(&self) -> usize {
        self.free.len()
    }

    /// Makes a chain available to the device. Returns its head, or None if the queue is full.
    pub(crate) fn add(&mut self, mem: &Mem, bufs: &[Buf]) -> Option<u16> {
        if bufs.is_empty() || self.free.len() < bufs.len() {
            return None;
        }
        let ids: Vec<u16> = (0..bufs.len()).filter_map(|_| self.free.pop()).collect();
        for (i, (id, b)) in ids.iter().zip(bufs).enumerate() {
            let d = self.desc + 16 * u64::from(*id);
            let mut flags = if b.writable { DESC_F_WRITE } else { 0 };
            let next = ids.get(i + 1).copied().unwrap_or(0);
            if i + 1 < ids.len() {
                flags |= DESC_F_NEXT;
            }
            mem.set_u64(d, b.addr);
            mem.set_u32(d + 8, b.len);
            mem.set_u16(d + 12, flags);
            mem.set_u16(d + 14, next);
        }
        let head = ids[0];
        let slot = u64::from(self.next_avail % self.size);
        mem.set_u16(self.avail + 4 + 2 * slot, head);
        mem.release();
        self.next_avail = self.next_avail.wrapping_add(1);
        mem.set_u16(self.avail + 2, self.next_avail);
        Some(head)
    }

    /// Takes the next chain the device has finished with: its head and the bytes written.
    pub(crate) fn pop_used(&mut self, mem: &Mem) -> Option<(u16, u32)> {
        let used_idx = mem.u16(self.used + 2);
        if used_idx == self.last_used {
            return None;
        }
        mem.acquire();
        let slot = u64::from(self.last_used % self.size);
        let elem = self.used + 4 + 8 * slot;
        let head = mem.u32(elem) as u16;
        let len = mem.u32(elem + 4);
        self.last_used = self.last_used.wrapping_add(1);
        let mut id = head;
        for _ in 0..self.size {
            self.free.push(id);
            let d = self.desc + 16 * u64::from(id);
            if mem.u16(d + 12) & DESC_F_NEXT == 0 {
                break;
            }
            id = mem.u16(d + 14);
        }
        Some((head, len))
    }

    /// The buffer address of a chain's first descriptor.
    pub(crate) fn head_addr(&self, mem: &Mem, head: u16) -> u64 {
        mem.u64(self.desc + 16 * u64::from(head))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm::MemRegion;

    fn mem(buf: &mut Vec<u8>) -> Mem {
        Mem::new(vec![MemRegion {
            slot: 0,
            guest_addr: 0,
            size: buf.len() as u64,
            host_addr: buf.as_mut_ptr() as u64,
        }])
    }

    #[test]
    fn test_add_and_pop_used() {
        let mut backing = vec![0u8; 1 << 16];
        let m = mem(&mut backing);
        let mut q = Queue::new(0, 4, 0x1000, 0x2000, 0x3000, &m);
        let bufs = [
            Buf { addr: 0x8000, len: 16, writable: false },
            Buf { addr: 0x9000, len: 512, writable: true },
        ];
        let head = q.add(&m, &bufs).unwrap();
        assert_eq!(m.u16(0x2002), 1, "avail idx published");
        assert_eq!(q.free_count(), 2);
        assert_eq!(q.head_addr(&m, head), 0x8000);
        assert!(q.pop_used(&m).is_none());

        // The device returns the chain.
        m.set_u32(0x3004, u32::from(head));
        m.set_u32(0x3008, 512);
        m.set_u16(0x3002, 1);
        assert_eq!(q.pop_used(&m), Some((head, 512)));
        assert_eq!(q.free_count(), 4, "both descriptors are free again");
    }

    #[test]
    fn test_full_queue() {
        let mut backing = vec![0u8; 1 << 16];
        let m = mem(&mut backing);
        let mut q = Queue::new(0, 2, 0x1000, 0x2000, 0x3000, &m);
        let b = Buf { addr: 0x8000, len: 8, writable: true };
        assert!(q.add(&m, &[b]).is_some());
        assert!(q.add(&m, &[b]).is_some());
        assert!(q.add(&m, &[b]).is_none());
    }
}
