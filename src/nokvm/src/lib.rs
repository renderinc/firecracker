// Copyright 2026 Render Services, Inc.
// SPDX-License-Identifier: Apache-2.0

//! A stand-in for the part of `kvm-ioctls` that Firecracker uses, for running
//! Firecracker without `/dev/kvm`.
//!
//! Firecracker's devices work on guest memory and eventfds; KVM only runs vCPUs
//! and connects guest notifications and interrupts to those eventfds. This crate
//! records that wiring and replaces the guest kernel with a small built-in guest
//! ([`guest`]) that drives the virtio devices from vCPU 0.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

mod guest;
mod system;
mod vcpu;
mod vm;

pub use kvm_ioctls::{
    Cap, Error, HypercallExit, IoEventAddress, KvmRunWrapper, NoDatamatch, SyncReg, VcpuExit,
};
pub use system::Kvm;
pub use vcpu::VcpuFd;
pub use vm::VmFd;

/// Mirrors `kvm_ioctls::ioctls`, for callers that name methods by full path.
pub mod ioctls {
    /// Mirrors `kvm_ioctls::ioctls::vcpu`.
    pub mod vcpu {
        pub use crate::vcpu::VcpuFd;
    }
}

/// Result type of every call, like `kvm_ioctls::Result`.
pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn errno<T>(code: i32) -> Result<T> {
    Err(Error::new(code))
}

/// An fd to stand in for a KVM fd. A memfd, since the jailer's chroot has no /dev/null.
pub(crate) fn placeholder_file(name: &std::ffi::CStr) -> Result<std::fs::File> {
    // SAFETY: name is a valid C string; the flags are valid.
    let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return errno(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EMFILE));
    }
    // SAFETY: fd is a freshly created descriptor we own.
    Ok(unsafe { <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(fd) })
}
