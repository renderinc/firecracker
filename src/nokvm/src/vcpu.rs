// Copyright 2026 Render Services, Inc.
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kvm_bindings::{
    CpuId, Msrs, Xsave, kvm_debugregs, kvm_enable_cap, kvm_fpu, kvm_guest_debug,
    kvm_lapic_state, kvm_mp_state, kvm_regs, kvm_run, kvm_sregs, kvm_vcpu_events, kvm_xcrs,
    kvm_xsave,
};

use crate::guest::{Engine, Exit};
use crate::system::{RUN_SIZE, TSC_KHZ};
use crate::vm::{VmShared, lock};
use crate::{Error, Result, VcpuExit, errno};

// The vCPU id lives at the end of the shared run page, so a handle made from a
// dup'd fd knows which vCPU it is without another syscall.
const ID_OFFSET: usize = RUN_SIZE - 8;
const KICK_POLL: Duration = Duration::from_millis(5);

#[derive(Debug)]
struct Regs {
    regs: kvm_regs,
    sregs: kvm_sregs,
    fpu: kvm_fpu,
    lapic: kvm_lapic_state,
    msrs: BTreeMap<u32, u64>,
    cpuid: Option<CpuId>,
    mp_state: kvm_mp_state,
    xsave_region: Box<[u32; 1024]>,
    xcrs: kvm_xcrs,
    debugregs: kvm_debugregs,
    events: kvm_vcpu_events,
    tsc_khz: u32,
}

impl Default for Regs {
    fn default() -> Self {
        Regs {
            regs: kvm_regs::default(),
            sregs: kvm_sregs::default(),
            fpu: kvm_fpu::default(),
            lapic: kvm_lapic_state::default(),
            msrs: BTreeMap::new(),
            cpuid: None,
            mp_state: kvm_mp_state::default(),
            xsave_region: Box::new([0; 1024]),
            xcrs: kvm_xcrs::default(),
            debugregs: kvm_debugregs::default(),
            events: kvm_vcpu_events::default(),
            tsc_khz: TSC_KHZ,
        }
    }
}

/// Replaces `kvm_ioctls::VcpuFd`.
///
/// Register state is stored and returned as set, so snapshots round-trip.
/// `run()` on vCPU 0 drives the built-in guest; other vCPUs only wait to be kicked.
#[derive(Debug)]
pub struct VcpuFd {
    file: File,
    run: *mut kvm_run,
    id: u64,
    shared: Arc<VmShared>,
    regs: Mutex<Regs>,
    // Engine is blocked until the next run() resumes it.
    engine_waiting: bool,
    mmio_buf: [u8; 8],
}

// SAFETY: `run` points at a shared mapping owned by this value; KVM's VcpuFd is Send too.
unsafe impl Send for VcpuFd {}

fn map_run(file: &File) -> Result<*mut kvm_run> {
    // SAFETY: maps RUN_SIZE bytes of a file we hold; checked below.
    let ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            RUN_SIZE,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            file.as_raw_fd(),
            0,
        )
    };
    if ptr == libc::MAP_FAILED {
        return errno(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::ENOMEM));
    }
    Ok(ptr.cast())
}

impl VcpuFd {
    pub(crate) fn new(id: u64, shared: Arc<VmShared>) -> Result<Self> {
        // SAFETY: the name is a valid C string.
        let fd = unsafe { libc::memfd_create(c"nokvm_vcpu".as_ptr(), libc::MFD_CLOEXEC) };
        if fd < 0 {
            return errno(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EMFILE));
        }
        // SAFETY: fd was just created and is owned here.
        let file = unsafe { File::from_raw_fd(fd) };
        if file.set_len(RUN_SIZE as u64).is_err() {
            return errno(libc::ENOMEM);
        }
        let run = map_run(&file)?;
        // SAFETY: ID_OFFSET + 8 is within the RUN_SIZE mapping and suitably aligned.
        unsafe { run.cast::<u8>().add(ID_OFFSET).cast::<u64>().write(id) };
        if id == 0 {
            *lock(&shared.engine) = Some(Engine::start(shared.clone())?);
        }
        Ok(Self::with(file, run, id, shared))
    }

    pub(crate) fn from_file(file: File, shared: Arc<VmShared>) -> Result<Self> {
        let run = map_run(&file)?;
        // SAFETY: as in new().
        let id = unsafe { run.cast::<u8>().add(ID_OFFSET).cast::<u64>().read() };
        Ok(Self::with(file, run, id, shared))
    }

    fn with(file: File, run: *mut kvm_run, id: u64, shared: Arc<VmShared>) -> Self {
        VcpuFd {
            file,
            run,
            id,
            shared,
            regs: Mutex::default(),
            engine_waiting: true,
            mmio_buf: [0; 8],
        }
    }

    fn immediate_exit(&self) -> bool {
        // SAFETY: run is a live mapping; volatile because another thread writes it.
        unsafe { std::ptr::addr_of!((*self.run).immediate_exit).read_volatile() != 0 }
    }

    /// Runs the vCPU until the guest needs an MMIO access or the thread is kicked.
    pub fn run(&mut self) -> Result<VcpuExit<'_>> {
        let engine = if self.id == 0 {
            lock(&self.shared.engine).clone()
        } else {
            None
        };
        let Some(engine) = engine else {
            while !self.immediate_exit() {
                // A futex wait: the vCPU seccomp filter allows futex but not clock_nanosleep.
                std::thread::park_timeout(KICK_POLL);
            }
            return Err(Error::new(libc::EINTR));
        };
        if self.engine_waiting {
            self.engine_waiting = false;
            engine.resume(self.mmio_buf);
        }
        let mut stop_requested = false;
        loop {
            match engine.next_exit(KICK_POLL) {
                Some(Exit::MmioRead { addr, len }) => {
                    self.engine_waiting = true;
                    self.mmio_buf = [0; 8];
                    return Ok(VcpuExit::MmioRead(addr, &mut self.mmio_buf[..len]));
                }
                Some(Exit::MmioWrite { addr, data, len }) => {
                    self.engine_waiting = true;
                    self.mmio_buf = data;
                    return Ok(VcpuExit::MmioWrite(addr, &self.mmio_buf[..len]));
                }
                Some(Exit::Parked) => {
                    self.engine_waiting = true;
                    return Err(Error::new(libc::EINTR));
                }
                None if !stop_requested && self.immediate_exit() => {
                    stop_requested = true;
                    engine.request_stop();
                }
                None => {}
            }
        }
    }

    /// The shared run page.
    pub fn get_kvm_run(&mut self) -> &mut kvm_run {
        // SAFETY: run is a live mapping owned by self.
        unsafe { &mut *self.run }
    }

    /// Sets `immediate_exit` in the shared run page.
    pub fn set_kvm_immediate_exit(&mut self, val: u8) {
        // SAFETY: as in immediate_exit().
        unsafe { std::ptr::addr_of_mut!((*self.run).immediate_exit).write_volatile(val) };
    }

    /// Stored general registers.
    pub fn get_regs(&self) -> Result<kvm_regs> {
        Ok(lock(&self.regs).regs)
    }

    /// Stores general registers.
    pub fn set_regs(&self, regs: &kvm_regs) -> Result<()> {
        lock(&self.regs).regs = *regs;
        Ok(())
    }

    /// Stored special registers.
    pub fn get_sregs(&self) -> Result<kvm_sregs> {
        Ok(lock(&self.regs).sregs)
    }

    /// Stores special registers.
    pub fn set_sregs(&self, sregs: &kvm_sregs) -> Result<()> {
        lock(&self.regs).sregs = *sregs;
        Ok(())
    }

    /// Stored FPU state.
    pub fn get_fpu(&self) -> Result<kvm_fpu> {
        Ok(lock(&self.regs).fpu)
    }

    /// Stores FPU state.
    pub fn set_fpu(&self, fpu: &kvm_fpu) -> Result<()> {
        lock(&self.regs).fpu = *fpu;
        Ok(())
    }

    /// Stores CPUID.
    pub fn set_cpuid2(&self, cpuid: &CpuId) -> Result<()> {
        lock(&self.regs).cpuid = Some(cpuid.clone());
        Ok(())
    }

    /// Stored CPUID.
    pub fn get_cpuid2(&self, num_entries: usize) -> Result<CpuId> {
        let regs = lock(&self.regs);
        let entries = regs.cpuid.as_ref().map(|c| c.as_slice().to_vec()).unwrap_or_default();
        let entries = &entries[..entries.len().min(num_entries)];
        CpuId::from_entries(entries).or_else(|_| errno(libc::ENOMEM))
    }

    /// Accepted and ignored.
    pub fn enable_cap(&self, _cap: &kvm_enable_cap) -> Result<()> {
        Ok(())
    }

    /// Stored local APIC state.
    pub fn get_lapic(&self) -> Result<kvm_lapic_state> {
        Ok(lock(&self.regs).lapic)
    }

    /// Stores local APIC state.
    pub fn set_lapic(&self, klapic: &kvm_lapic_state) -> Result<()> {
        lock(&self.regs).lapic = *klapic;
        Ok(())
    }

    /// Fills each requested MSR from what was stored (zero if never set).
    pub fn get_msrs(&self, msrs: &mut Msrs) -> Result<usize> {
        let regs = lock(&self.regs);
        for entry in msrs.as_mut_slice() {
            entry.data = regs.msrs.get(&entry.index).copied().unwrap_or(0);
        }
        Ok(msrs.as_slice().len())
    }

    /// Stores MSRs.
    pub fn set_msrs(&self, msrs: &Msrs) -> Result<usize> {
        let mut regs = lock(&self.regs);
        for entry in msrs.as_slice() {
            regs.msrs.insert(entry.index, entry.data);
        }
        Ok(msrs.as_slice().len())
    }

    /// Stored multiprocessing state.
    pub fn get_mp_state(&self) -> Result<kvm_mp_state> {
        Ok(lock(&self.regs).mp_state)
    }

    /// Stores multiprocessing state.
    pub fn set_mp_state(&self, mp_state: kvm_mp_state) -> Result<()> {
        lock(&self.regs).mp_state = mp_state;
        Ok(())
    }

    /// Stored legacy XSAVE area.
    pub fn get_xsave(&self) -> Result<kvm_xsave> {
        let mut xsave = kvm_xsave::default();
        xsave.region = *lock(&self.regs).xsave_region;
        Ok(xsave)
    }

    /// Unsupported: KVM_CAP_XSAVE2 is reported absent.
    ///
    /// # Safety
    ///
    /// Never touches `xsave`.
    pub unsafe fn get_xsave2(&self, _xsave: &mut Xsave) -> Result<()> {
        errno(libc::EINVAL)
    }

    /// Stores the legacy XSAVE area.
    ///
    /// # Safety
    ///
    /// Only reads the fixed-size region.
    pub unsafe fn set_xsave(&self, xsave: &kvm_xsave) -> Result<()> {
        *lock(&self.regs).xsave_region = xsave.region;
        Ok(())
    }

    /// Stores the fixed part of an XSAVE2 buffer.
    ///
    /// # Safety
    ///
    /// Only reads the fixed-size region.
    pub unsafe fn set_xsave2(&self, xsave: &Xsave) -> Result<()> {
        *lock(&self.regs).xsave_region = xsave.as_fam_struct_ref().xsave.region;
        Ok(())
    }

    /// Stored XCRs.
    pub fn get_xcrs(&self) -> Result<kvm_xcrs> {
        Ok(lock(&self.regs).xcrs)
    }

    /// Stores XCRs.
    pub fn set_xcrs(&self, xcrs: &kvm_xcrs) -> Result<()> {
        lock(&self.regs).xcrs = *xcrs;
        Ok(())
    }

    /// Stored debug registers.
    pub fn get_debug_regs(&self) -> Result<kvm_debugregs> {
        Ok(lock(&self.regs).debugregs)
    }

    /// Stores debug registers.
    pub fn set_debug_regs(&self, debug_regs: &kvm_debugregs) -> Result<()> {
        lock(&self.regs).debugregs = *debug_regs;
        Ok(())
    }

    /// Stored vCPU events.
    pub fn get_vcpu_events(&self) -> Result<kvm_vcpu_events> {
        Ok(lock(&self.regs).events)
    }

    /// Stores vCPU events.
    pub fn set_vcpu_events(&self, vcpu_events: &kvm_vcpu_events) -> Result<()> {
        lock(&self.regs).events = *vcpu_events;
        Ok(())
    }

    /// Accepted and ignored.
    pub fn set_guest_debug(&self, _debug_struct: &kvm_guest_debug) -> Result<()> {
        Ok(())
    }

    /// Accepted and ignored.
    pub fn kvmclock_ctrl(&self) -> Result<()> {
        Ok(())
    }

    /// The TSC frequency.
    pub fn get_tsc_khz(&self) -> Result<u32> {
        Ok(lock(&self.regs).tsc_khz)
    }

    /// Stores the TSC frequency.
    pub fn set_tsc_khz(&self, freq: u32) -> Result<()> {
        lock(&self.regs).tsc_khz = freq;
        Ok(())
    }

    /// Accepted and ignored.
    pub fn nmi(&self) -> Result<()> {
        Ok(())
    }

    /// Accepted and ignored.
    pub fn smi(&self) -> Result<()> {
        Ok(())
    }
}

impl AsRawFd for VcpuFd {
    fn as_raw_fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }
}

impl Drop for VcpuFd {
    fn drop(&mut self) {
        // SAFETY: unmaps the mapping created in map_run.
        unsafe { libc::munmap(self.run.cast(), RUN_SIZE) };
    }
}
