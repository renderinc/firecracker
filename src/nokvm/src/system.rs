// Copyright 2026 Render Services, Inc.
// SPDX-License-Identifier: Apache-2.0

use std::arch::x86_64::__cpuid_count;
use std::fs::File;
use std::os::fd::{AsRawFd, RawFd};
use std::os::raw::c_ulong;

use kvm_bindings::{
    CpuId, KVM_API_VERSION, KVM_CPUID_FLAG_SIGNIFCANT_INDEX, MsrList, Msrs, kvm_cpuid_entry2,
};

use crate::vm::VmFd;
use crate::{Cap, Result, errno};

/// Size of each vCPU's shared run page, as `KVM_GET_VCPU_MMAP_SIZE` would report.
pub(crate) const RUN_SIZE: usize = 4096;

/// TSC frequency reported to Firecracker. Constant, so a restore never needs TSC scaling.
pub(crate) const TSC_KHZ: u32 = 2_000_000;

const MAX_MEMSLOTS: i32 = 32764;
const MAX_VCPUS: i32 = 255;

// Leaves whose ECX subleaf selects different data.
const INDEXED_LEAVES: [u32; 14] = [
    0x4, 0x7, 0xb, 0xd, 0xf, 0x10, 0x12, 0x14, 0x17, 0x18, 0x1d, 0x1e, 0x1f, 0x24,
];

// MSRs offered for saving: the ones Firecracker saves when KVM supports them.
const MSR_INDICES: [u32; 26] = [
    0x10, 0x11, 0x12, 0x3b, 0x48, 0x174, 0x175, 0x176, 0x1a0, 0x277, 0x6e0, 0x122, 0x10a,
    0xc000_0080, 0xc000_0081, 0xc000_0082, 0xc000_0083, 0xc000_0084, 0xc000_0102, 0xc000_0103,
    0x4b56_4d00, 0x4b56_4d01, 0x4b56_4d02, 0x4b56_4d03, 0x4b56_4d04, 0x4b56_4d05,
];

/// Replaces `kvm_ioctls::Kvm`. Nothing is opened under `/dev`.
#[derive(Debug)]
pub struct Kvm {
    // Stands in for the /dev/kvm fd wherever a raw fd is asked for.
    file: File,
}

impl Kvm {
    /// Creates the stand-in. Never fails for lack of KVM.
    pub fn new() -> Result<Self> {
        match File::open("/dev/null") {
            Ok(file) => Ok(Kvm { file }),
            Err(err) => errno(err.raw_os_error().unwrap_or(libc::EIO)),
        }
    }

    /// The KVM API version Firecracker expects.
    pub fn get_api_version(&self) -> i32 {
        i32::try_from(KVM_API_VERSION).unwrap_or(12)
    }

    /// Reports a capability by its raw number.
    pub fn check_extension_raw(&self, c: c_ulong) -> i32 {
        cap_value(c)
    }

    /// Reports a capability's value.
    pub fn check_extension_int(&self, c: Cap) -> i32 {
        cap_value(c as c_ulong)
    }

    /// Reports whether a capability is present.
    pub fn check_extension(&self, c: Cap) -> bool {
        self.check_extension_int(c) > 0
    }

    /// Size of a vCPU's run page.
    pub fn get_vcpu_mmap_size(&self) -> Result<usize> {
        Ok(RUN_SIZE)
    }

    /// Recommended vCPU count.
    pub fn get_nr_vcpus(&self) -> usize {
        4
    }

    /// Memory slot limit.
    pub fn get_nr_memslots(&self) -> usize {
        usize::try_from(MAX_MEMSLOTS).unwrap_or(32)
    }

    /// vCPU limit.
    pub fn get_max_vcpus(&self) -> usize {
        usize::try_from(MAX_VCPUS).unwrap_or(1)
    }

    /// Highest vCPU id.
    pub fn get_max_vcpu_id(&self) -> usize {
        self.get_max_vcpus()
    }

    /// The host's CPUID, so Firecracker's CPU setup runs on real data.
    pub fn get_supported_cpuid(&self, num_entries: usize) -> Result<CpuId> {
        host_cpuid(num_entries)
    }

    /// Same as [`Kvm::get_supported_cpuid`].
    pub fn get_emulated_cpuid(&self, num_entries: usize) -> Result<CpuId> {
        host_cpuid(num_entries)
    }

    /// MSRs Firecracker may save.
    pub fn get_msr_index_list(&self) -> Result<MsrList> {
        MsrList::from_entries(&MSR_INDICES).or_else(|_| errno(libc::ENOMEM))
    }

    /// No feature MSRs are offered.
    pub fn get_msr_feature_index_list(&self) -> Result<MsrList> {
        MsrList::new(0).or_else(|_| errno(libc::ENOMEM))
    }

    /// Feature MSRs read as zero.
    pub fn get_msrs(&self, msrs: &mut Msrs) -> Result<usize> {
        for entry in msrs.as_mut_slice() {
            entry.data = 0;
        }
        Ok(msrs.as_slice().len())
    }

    /// Creates a VM.
    pub fn create_vm(&self) -> Result<VmFd> {
        VmFd::new()
    }

    /// Creates a VM; the type is ignored.
    pub fn create_vm_with_type(&self, _vm_type: u64) -> Result<VmFd> {
        VmFd::new()
    }
}

impl AsRawFd for Kvm {
    fn as_raw_fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }
}

pub(crate) fn cap_value(c: c_ulong) -> i32 {
    match u32::try_from(c).unwrap_or(u32::MAX) {
        kvm_bindings::KVM_CAP_NR_MEMSLOTS => MAX_MEMSLOTS,
        kvm_bindings::KVM_CAP_NR_VCPUS | kvm_bindings::KVM_CAP_MAX_VCPUS => MAX_VCPUS,
        // Absent, so Firecracker takes its simpler paths.
        kvm_bindings::KVM_CAP_XSAVE2
        | kvm_bindings::KVM_CAP_TSC_CONTROL
        | kvm_bindings::KVM_CAP_MSI_DEVID
        | kvm_bindings::KVM_CAP_SET_GUEST_DEBUG
        | kvm_bindings::KVM_CAP_GUEST_MEMFD
        | kvm_bindings::KVM_CAP_MEMORY_ATTRIBUTES
        | kvm_bindings::KVM_CAP_USER_MEMORY2 => 0,
        _ => 1,
    }
}

fn cpuid(leaf: u32, subleaf: u32) -> kvm_cpuid_entry2 {
    let r = __cpuid_count(leaf, subleaf);
    kvm_cpuid_entry2 {
        function: leaf,
        index: subleaf,
        flags: 0,
        eax: r.eax,
        ebx: r.ebx,
        ecx: r.ecx,
        edx: r.edx,
        ..Default::default()
    }
}

fn host_cpuid(num_entries: usize) -> Result<CpuId> {
    let mut entries = Vec::new();
    for base in [0u32, 0x8000_0000] {
        let max = cpuid(base, 0).eax;
        for leaf in base..=max.min(base + 0x40) {
            if INDEXED_LEAVES.contains(&leaf) {
                for subleaf in 0..64 {
                    let mut e = cpuid(leaf, subleaf);
                    if subleaf > 0 && e.eax == 0 && e.ebx == 0 && e.ecx == 0 && e.edx == 0 {
                        break;
                    }
                    e.flags = KVM_CPUID_FLAG_SIGNIFCANT_INDEX;
                    entries.push(e);
                }
            } else {
                entries.push(cpuid(leaf, 0));
            }
        }
    }
    // KVM's paravirtual leaves: signature "KVMKVMKVM".
    entries.push(kvm_cpuid_entry2 {
        function: 0x4000_0000,
        eax: 0x4000_0001,
        ebx: 0x4b4d_564b,
        ecx: 0x564b_4d56,
        edx: 0x4d,
        ..Default::default()
    });
    entries.push(kvm_cpuid_entry2 {
        function: 0x4000_0001,
        ..Default::default()
    });
    entries.truncate(num_entries);
    CpuId::from_entries(&entries).or_else(|_| errno(libc::ENOMEM))
}
