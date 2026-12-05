// Copyright 2026 Render Services, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Guest-physical memory access through the regions Firecracker registered.

use std::sync::atomic::{Ordering, fence};

use crate::vm::MemRegion;

/// Guest memory as the guest sees it.
#[derive(Debug, Clone, Default)]
pub(crate) struct Mem {
    regions: Vec<MemRegion>,
}

impl Mem {
    pub(crate) fn new(regions: Vec<MemRegion>) -> Self {
        Mem { regions }
    }

    /// End of the region that starts at guest address 0 (the RAM below the MMIO gap).
    pub(crate) fn low_ram_end(&self) -> u64 {
        self.regions
            .iter()
            .find(|r| r.guest_addr == 0)
            .map_or(0, |r| r.size)
    }

    fn host_ptr(&self, gpa: u64, len: usize) -> Option<*mut u8> {
        let r = self
            .regions
            .iter()
            .find(|r| gpa >= r.guest_addr && gpa + len as u64 <= r.guest_addr + r.size)?;
        Some((r.host_addr + (gpa - r.guest_addr)) as *mut u8)
    }

    pub(crate) fn read(&self, gpa: u64, buf: &mut [u8]) -> bool {
        let Some(p) = self.host_ptr(gpa, buf.len()) else {
            return false;
        };
        // SAFETY: the range lies inside a registered, mapped guest region.
        unsafe { std::ptr::copy_nonoverlapping(p, buf.as_mut_ptr(), buf.len()) };
        true
    }

    pub(crate) fn write(&self, gpa: u64, buf: &[u8]) -> bool {
        let Some(p) = self.host_ptr(gpa, buf.len()) else {
            return false;
        };
        // SAFETY: as in read().
        unsafe { std::ptr::copy_nonoverlapping(buf.as_ptr(), p, buf.len()) };
        true
    }

    pub(crate) fn fill(&self, gpa: u64, len: usize, byte: u8) -> bool {
        let Some(p) = self.host_ptr(gpa, len) else {
            return false;
        };
        // SAFETY: as in read().
        unsafe { std::ptr::write_bytes(p, byte, len) };
        true
    }

    pub(crate) fn read_vec(&self, gpa: u64, len: usize) -> Vec<u8> {
        let mut v = vec![0; len];
        self.read(gpa, &mut v);
        v
    }

    pub(crate) fn u16(&self, gpa: u64) -> u16 {
        let mut b = [0; 2];
        self.read(gpa, &mut b);
        u16::from_le_bytes(b)
    }

    pub(crate) fn u32(&self, gpa: u64) -> u32 {
        let mut b = [0; 4];
        self.read(gpa, &mut b);
        u32::from_le_bytes(b)
    }

    pub(crate) fn u64(&self, gpa: u64) -> u64 {
        let mut b = [0; 8];
        self.read(gpa, &mut b);
        u64::from_le_bytes(b)
    }

    pub(crate) fn set_u16(&self, gpa: u64, v: u16) {
        self.write(gpa, &v.to_le_bytes());
    }

    pub(crate) fn set_u32(&self, gpa: u64, v: u32) {
        self.write(gpa, &v.to_le_bytes());
    }

    pub(crate) fn set_u64(&self, gpa: u64, v: u64) {
        self.write(gpa, &v.to_le_bytes());
    }

    /// Orders earlier writes before later ones, as a guest's `virtio_wmb` would.
    pub(crate) fn release(&self) {
        fence(Ordering::Release);
    }

    /// Orders later reads after earlier ones, as a guest's `virtio_rmb` would.
    pub(crate) fn acquire(&self) {
        fence(Ordering::Acquire);
    }
}
