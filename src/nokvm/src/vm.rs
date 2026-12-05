// Copyright 2026 Render Services, Inc.
// SPDX-License-Identifier: Apache-2.0

use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::raw::c_ulong;
use std::sync::{Arc, Mutex, MutexGuard};

use kvm_bindings::{
    KVM_CLOCK_REALTIME, KVM_CLOCK_TSC_STABLE, KvmIrqRouting, kvm_clock_data, kvm_enable_cap,
    kvm_irqchip, kvm_msi, kvm_pit_config, kvm_pit_state2, kvm_userspace_memory_region,
};
use vmm_sys_util::eventfd::EventFd;

use crate::guest::Engine;
use crate::system::{RUN_SIZE, cap_value};
use crate::vcpu::VcpuFd;
use crate::{Cap, IoEventAddress, Result, errno};

/// A guest memory region as registered with `KVM_SET_USER_MEMORY_REGION`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct MemRegion {
    pub slot: u32,
    pub guest_addr: u64,
    pub size: u64,
    pub host_addr: u64,
}

/// An ioeventfd: a guest write to `addr` (matching `datamatch`, if set) signals `fd`.
#[derive(Debug)]
pub(crate) struct IoEvent {
    pub addr: u64,
    pub datamatch: Option<u64>,
    pub fd: EventFd,
}

#[derive(Debug, Default)]
struct Blobs {
    irqchips: [Option<kvm_irqchip>; 3],
    pit: Option<kvm_pit_state2>,
    // Guest clock minus host CLOCK_MONOTONIC, in nanoseconds.
    clock_offset: i128,
}

/// State shared by a VM's fds: what KVM would hold in the kernel.
#[derive(Debug, Default)]
pub(crate) struct VmShared {
    pub regions: Mutex<Vec<MemRegion>>,
    pub irqfds: Mutex<Vec<(u32, EventFd)>>,
    pub ioevents: Mutex<Vec<IoEvent>>,
    blobs: Mutex<Blobs>,
    pub engine: Mutex<Option<Arc<Engine>>>,
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Replaces `kvm_ioctls::VmFd`.
#[derive(Debug)]
pub struct VmFd {
    file: File,
    pub(crate) shared: Arc<VmShared>,
}

pub(crate) fn monotonic_ns() -> i128 {
    clock_ns(libc::CLOCK_MONOTONIC)
}

pub(crate) fn realtime_ns() -> i128 {
    clock_ns(libc::CLOCK_REALTIME)
}

fn clock_ns(clock: libc::clockid_t) -> i128 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts is a valid timespec for clock_gettime to fill.
    unsafe { libc::clock_gettime(clock, &mut ts) };
    i128::from(ts.tv_sec) * 1_000_000_000 + i128::from(ts.tv_nsec)
}

fn dup_eventfd(fd: &EventFd) -> Result<EventFd> {
    fd.try_clone()
        .or_else(|e| errno(e.raw_os_error().unwrap_or(libc::EBADF)))
}

impl VmFd {
    pub(crate) fn new() -> Result<Self> {
        match File::open("/dev/null") {
            Ok(file) => Ok(VmFd {
                file,
                shared: Arc::default(),
            }),
            Err(e) => errno(e.raw_os_error().unwrap_or(libc::EIO)),
        }
    }

    /// Records a memory region; a zero size deletes the slot.
    ///
    /// # Safety
    ///
    /// The host range must stay mapped while registered, as with KVM.
    pub unsafe fn set_user_memory_region(
        &self,
        region: kvm_userspace_memory_region,
    ) -> Result<()> {
        let mut regions = lock(&self.shared.regions);
        regions.retain(|r| r.slot != region.slot);
        if region.memory_size > 0 {
            regions.push(MemRegion {
                slot: region.slot,
                guest_addr: region.guest_phys_addr,
                size: region.memory_size,
                host_addr: region.userspace_addr,
            });
            regions.sort_by_key(|r| r.guest_addr);
        }
        Ok(())
    }

    /// Accepted and ignored.
    pub fn set_tss_address(&self, _offset: usize) -> Result<()> {
        Ok(())
    }

    /// Accepted and ignored.
    pub fn set_identity_map_address(&self, _address: u64) -> Result<()> {
        Ok(())
    }

    /// Accepted; the chips are just stored state.
    pub fn create_irq_chip(&self) -> Result<()> {
        Ok(())
    }

    /// Returns the stored chip state.
    pub fn get_irqchip(&self, irqchip: &mut kvm_irqchip) -> Result<()> {
        let blobs = lock(&self.shared.blobs);
        let Some(slot) = blobs.irqchips.get(irqchip.chip_id as usize) else {
            return errno(libc::EINVAL);
        };
        if let Some(stored) = slot {
            *irqchip = *stored;
        } else {
            let chip_id = irqchip.chip_id;
            *irqchip = kvm_irqchip::default();
            irqchip.chip_id = chip_id;
        }
        Ok(())
    }

    /// Stores chip state.
    pub fn set_irqchip(&self, irqchip: &kvm_irqchip) -> Result<()> {
        let mut blobs = lock(&self.shared.blobs);
        match blobs.irqchips.get_mut(irqchip.chip_id as usize) {
            Some(slot) => {
                *slot = Some(*irqchip);
                Ok(())
            }
            None => errno(libc::EINVAL),
        }
    }

    /// Accepted; the PIT is just stored state.
    pub fn create_pit2(&self, _pit_config: kvm_pit_config) -> Result<()> {
        Ok(())
    }

    /// Returns the stored PIT state.
    pub fn get_pit2(&self) -> Result<kvm_pit_state2> {
        Ok(lock(&self.shared.blobs).pit.unwrap_or_default())
    }

    /// Stores PIT state.
    pub fn set_pit2(&self, pitstate: &kvm_pit_state2) -> Result<()> {
        lock(&self.shared.blobs).pit = Some(*pitstate);
        Ok(())
    }

    /// The guest clock, with the realtime value restore asks for.
    pub fn get_clock(&self) -> Result<kvm_clock_data> {
        let offset = lock(&self.shared.blobs).clock_offset;
        let clock = monotonic_ns() + offset;
        Ok(kvm_clock_data {
            clock: u64::try_from(clock.max(0)).unwrap_or(0),
            flags: KVM_CLOCK_REALTIME | KVM_CLOCK_TSC_STABLE,
            realtime: u64::try_from(realtime_ns().max(0)).unwrap_or(0),
            ..Default::default()
        })
    }

    /// Sets the guest clock.
    pub fn set_clock(&self, clock: &kvm_clock_data) -> Result<()> {
        lock(&self.shared.blobs).clock_offset = i128::from(clock.clock) - monotonic_ns();
        Ok(())
    }

    /// Accepted; MSIs are only used by PCI devices.
    pub fn signal_msi(&self, _msi: kvm_msi) -> Result<libc::c_int> {
        Ok(1)
    }

    /// Accepted and ignored.
    pub fn set_gsi_routing(&self, _irq_routing: &KvmIrqRouting) -> Result<()> {
        Ok(())
    }

    /// Records an ioeventfd.
    pub fn register_ioevent<T: Into<u64>>(
        &self,
        fd: &EventFd,
        addr: &IoEventAddress,
        datamatch: T,
    ) -> Result<()> {
        let datamatch = (std::mem::size_of::<T>() > 0).then(|| datamatch.into());
        let addr = match addr {
            IoEventAddress::Mmio(a) | IoEventAddress::Pio(a) => *a,
        };
        lock(&self.shared.ioevents).push(IoEvent {
            addr,
            datamatch,
            fd: dup_eventfd(fd)?,
        });
        Ok(())
    }

    /// Forgets an ioeventfd.
    pub fn unregister_ioevent<T: Into<u64>>(
        &self,
        _fd: &EventFd,
        addr: &IoEventAddress,
        datamatch: T,
    ) -> Result<()> {
        let datamatch = (std::mem::size_of::<T>() > 0).then(|| datamatch.into());
        let addr = match addr {
            IoEventAddress::Mmio(a) | IoEventAddress::Pio(a) => *a,
        };
        lock(&self.shared.ioevents).retain(|e| !(e.addr == addr && e.datamatch == datamatch));
        Ok(())
    }

    /// No dirty tracking: reports nothing dirty.
    pub fn get_dirty_log(&self, _slot: u32, memory_size: usize) -> Result<Vec<u64>> {
        let pages = memory_size.div_ceil(4096);
        Ok(vec![0; pages.div_ceil(64)])
    }

    /// Records an irqfd for `gsi`.
    pub fn register_irqfd(&self, fd: &EventFd, gsi: u32) -> Result<()> {
        lock(&self.shared.irqfds).push((gsi, dup_eventfd(fd)?));
        Ok(())
    }

    /// Forgets the irqfd for `gsi`.
    pub fn unregister_irqfd(&self, _fd: &EventFd, gsi: u32) -> Result<()> {
        lock(&self.shared.irqfds).retain(|(g, _)| *g != gsi);
        Ok(())
    }

    /// Accepted and ignored.
    pub fn set_irq_line(&self, _irq: u32, _active: bool) -> Result<()> {
        Ok(())
    }

    /// Creates a vCPU.
    pub fn create_vcpu(&self, id: u64) -> Result<VcpuFd> {
        VcpuFd::new(id, self.shared.clone())
    }

    /// Opens another handle to an existing vCPU from a dup of its fd.
    ///
    /// # Safety
    ///
    /// `fd` must be a vCPU fd from this VM; ownership passes to the result.
    pub unsafe fn create_vcpu_from_rawfd(&self, fd: RawFd) -> Result<VcpuFd> {
        // SAFETY: the caller hands us ownership of a valid fd.
        let file = unsafe { File::from_raw_fd(fd) };
        VcpuFd::from_file(file, self.shared.clone())
    }

    /// Accepted and ignored.
    pub fn enable_cap(&self, _cap: &kvm_enable_cap) -> Result<()> {
        Ok(())
    }

    /// Size of a vCPU's run page.
    pub fn run_size(&self) -> usize {
        RUN_SIZE
    }

    /// Reports a capability's value.
    pub fn check_extension_int(&self, c: Cap) -> i32 {
        cap_value(c as c_ulong)
    }

    /// Reports a capability by its raw number.
    pub fn check_extension_raw(&self, c: c_ulong) -> i32 {
        cap_value(c)
    }

    /// Reports whether a capability is present.
    pub fn check_extension(&self, c: Cap) -> bool {
        self.check_extension_int(c) > 0
    }
}

impl AsRawFd for VmFd {
    fn as_raw_fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }
}
