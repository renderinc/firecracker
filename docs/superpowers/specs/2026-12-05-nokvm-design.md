# Firecracker without KVM ("nokvm") for host-side testing

Date: 2026-12-05. Status: v1 in progress.

## Intent

Run the real sandbox stack on a node (vmmanager, jailer, systemd, netns and tap, ublk and ublkserver, snapshots and the snapshot cache) with one thing removed: `/dev/kvm`. A Firecracker build with the `nokvm` cargo feature replaces KVM with an in-process fake, and replaces the guest kernel with a small built-in "stand-in guest". The goal is to supplant most dev-cluster and TiC (tests-in-cluster) runs with cheap churn, load and failure tests: no guest RAM, no guest boot, hundreds of VMs per node, and the ability to run on hosts without `/dev/kvm`.

## Goals

- v1 (host-side lifecycle): vmmanager can create, initialize, pause, resume, snapshot (runtime and filesystem), restore and delete a nokvm VM through its normal code paths, on a real node, with no vmmanager code change.
- The stand-in guest drives Firecracker's real virtio devices: block (including the fork's `O_DIRECT` mode, so ublkserver serves real requests), vsock, net and balloon.
- Later (guest-visible checks, added piece by piece): exec and file API on vsock port 8080, disk-content checks after restore, TCP through the tap for egress tests, and the UFFD restore path.

## Non-goals

- Running real guest code. Anything that depends on the guest kernel, init, pty or sandboxserver's real behavior stays with TiC on real nodes.
- Performance numbers. Start latency without a guest boot is not representative.
- aarch64 support, PCI transport, vhost-user, memory hotplug, Nitro Enclaves.

## Anti-goals

- Changing the production binary. Everything is behind the `nokvm` feature; a default build is byte-for-byte unaffected in behavior.
- A nokvm snapshot being restorable by real Firecracker. Its CPU and interrupt state are placeholders.
- Large diffs in upstream files that make rebasing the fork painful.

## Constraints

- Fork: renderinc/firecracker, base branch `render/v1.18` (upstream v1.18 plus CI, a release workflow and virtio-blk `O_DIRECT`). Work happens on `render/nokvm`.
- Target: `x86_64-unknown-linux-musl`, static, like the release build.
- vmmanager discovers binaries by version from `<versions dir>/<version>/{firecracker,jailer}`, reading `firecracker --version` ("Firecracker v<version>"), and can be told a default version. The nokvm build reports `1.18.0-nokvm`, so it can be staged next to real builds and is never confused with them; vmmanager records the version in runtime snapshot manifests, which keeps nokvm snapshots away from real Firecracker.
- vmmanager's guest protocol is HTTP over vsock port 8080: `POST /initialize` (JSON `env_vars`, `shared_filesystems`), `POST /resume`, `GET /activity` (JSON `ready`, `active_operations`, `idle_since`, validated strictly), plus exec endpoints. Initialize retries every 10 ms for 10 s with a 1 s per-request timeout.

## Approaches considered

1. **Picked: no-KVM mode inside the fork, with an in-process stand-in guest.** Firecracker's device emulation works on guest memory (a plain mmap) and eventfds. KVM only runs vCPUs and connects guest notifications and interrupts to eventfds. Replacing the KVM ioctl layer keeps everything else in Firecracker real.
2. A separate fake Firecracker written against the API spec. Rejected: it fakes Firecracker's devices, snapshot format and device holding, which is what we want to test.
3. Approach 1 with the stand-in guest in a separate process (vhost-user style). Kept as an option if the guest-visible work is easier in Go; it adds a protocol to maintain.
4. Considered later, not picked: emulate `/dev/kvm` from outside an unmodified Firecracker with seccomp user notification (intercept KVM ioctls, inject fds with `SECCOMP_ADDFD`, reach eventfds with `pidfd_getfd` and guest memory through `/proc/<pid>/mem`). Zero fork diff, but a much harder supervisor (fd injection across the jail, netns-scoped sockets, emulating `KVM_RUN` across processes).

## Design

### Swapping the KVM layer at the crate boundary

The vmm crate uses KVM only through the `kvm-ioctls` crate (about 100 references in x86_64 code, in `vstate/`, `arch/x86_64/`, `device_manager/mmio.rs`). A new workspace crate, `src/kvm-fake`, exposes the same API subset: `Kvm`, `VmFd` and `VcpuFd` are reimplemented; data types (`Cap`, `VcpuExit`, `IoEventAddress`, `NoDatamatch`, `Error`, kvm-bindings structs) are re-exported from the real crates. The vmm crate depends on the real crate under a renamed key and on the fake one optionally, and its crate root aliases whichever is active as `kvm_ioctls`, so existing `use kvm_ioctls::...` lines compile unchanged. Upstream files change only where a call can't be faked (expected: a handful of lines).

What the fake does:

- `Kvm`: no `/dev/kvm`. Reports the capabilities Firecracker requires; `get_supported_cpuid` returns the host's CPUID leaves (from the `cpuid` instruction) so Firecracker's CPU normalization runs on real data; returns a fixed MSR index list and a fixed TSC frequency.
- `VmFd`: records memory regions (slot, guest address, size, host address), irqfds (GSI to eventfd) and ioeventfds (address and datamatch to eventfd). Stores irqchip, PIT and clock blobs and returns them on get. One shared `FakeVm` state per VM.
- `VcpuFd`: stores whatever register state Firecracker sets and returns it on get, so snapshot save and restore round-trip. `run()` on vCPU 0 drives the stand-in guest; other vCPUs block until kicked. When the guest has nothing to do, `run()` waits in `ppoll` on the irqfds and a timer, and returns `EINTR` when Firecracker kicks the thread with its signal, so pause, resume, snapshot and shutdown go through Firecracker's normal vCPU event loop.

### The stand-in guest

A state machine run from vCPU 0's `run()`. It talks to devices the way a guest kernel does:

- Discovery: parses `virtio_mmio.device=<size>@<addr>:<irq>` entries from the kernel command line Firecracker wrote into guest memory.
- Setup: virtio-mmio register reads and writes are returned from `run()` as `VcpuExit::MmioRead`/`MmioWrite`, so Firecracker's real MMIO bus and device activation run. Queue notifications are delivered by writing the device's ioeventfd directly, as KVM would. Interrupts arrive on the irqfds; the guest reads `InterruptStatus` and acks through MMIO.
- Memory: virtqueues and buffers live in a region the stand-in reserves at the top of guest RAM. The kernel image Firecracker loads is ignored.
- State: the stand-in keeps its state (virtqueue positions, device list, counters) in a fixed page of guest RAM, so a snapshot captures it and a restored VM, in a new process, resumes from it. vsock connections are dropped across a restore, as in real Firecracker, which sends a transport reset event.

Device behavior in v1:

- vsock: a guest-side virtio-vsock stream implementation (request, response, read-write, credit update, shutdown, reset) and a minimal HTTP/1.1 server on port 8080 answering `/initialize`, `/resume` and `/activity` (ready, zero active operations, `idle_since` set at initialize). Other paths return 404.
- block: every drive is read in a seeded pattern. Writable drives also get write checks in the last 1 MiB of the device: read the original block, write a pattern, flush, read it back, then write the original back. The disk's contents end up unchanged, so a filesystem on it stays intact even if something real mounts it later. A mismatch is logged loudly and counted.
- net: completes setup and keeps RX buffers posted so the tap never stalls; received frames are dropped.
- balloon: completes setup and answers stats requests with zeros; inflate and deflate requests are acknowledged.

- exec (needed in v1, because filesystem snapshot capture runs guest commands and fails on an error or a 404): `POST /exec` answers exit 0 for the commands capture sends (`fsfreeze`, `mount`, `umount`, `mkdir`, `sync`). `fsfreeze -f` pauses the stand-in's block writes and `fsfreeze -u` resumes them, so the host never clones a disk mid-write. Other commands return exit 127.

Configuration: v1 uses built-in defaults. The stand-in also reads `nokvm.*=` keys from the kernel command line, but vmmanager builds boot args itself with no hook for extra keys, so per-VM settings (rates, fault injection) need a small vmmanager change later.

### Seccomp

Firecracker compiles per-thread seccomp filters into the binary. The stand-in guest runs on the vCPU thread and needs a few extra syscalls (`ppoll`, eventfd `read`/`write`, `timerfd` calls). A nokvm build uses a filter file with those additions, so seccomp stays on.

### Testing

- Unit tests in `kvm-fake` for the virtqueue driver, the vsock state machine and the HTTP server, against in-memory fakes.
- An integration script that runs the nokvm binary without `/dev/kvm` (in an amd64 container): boot from a config file with a file-backed drive and vsock, call `/initialize` and `/activity` through the vsock UDS, pause and resume, take a full snapshot, load it in a new process, and call `/activity` again.
- The integration script runs on real x86_64 Linux (a dev node). Under Rosetta or qemu-user, x86_64 seccomp filters and CPUID setup misbehave, so the Mac only compiles and runs unit tests.
- v1 acceptance on the user's personal AWS dev cluster: stage the build as `1.18.0-nokvm` in `/srv/firecracker/versions` on the dev node, set vmmanager's `RENDER_FC_DEFAULT_VERSION` to it (a DaemonSet-wide setting, acceptable only on a personal cluster), run create, initialize, runtime and filesystem snapshots, restore and delete, plus a small churn loop, then revert the setting and delete the test sandboxes and snapshots.

### Known gaps (follow-ups)

- Node isolation. A nokvm node must not receive real sandboxes, and its snapshots must not reach real VMs: any installed Firecracker version passes the runtime compatibility check, and filesystem snapshot manifests carry no Firecracker version at all. Production-like use needs a dedicated node pool (taint and label), its own vmmanager DaemonSet or config, and a separate snapshot registry or namespace. This is the user's call.
- `O_DIRECT` drives. vmmanager doesn't set the fork's `direct_io` drive option yet, so v1 doesn't exercise it.

### Notes for the fake

- `VcpuHandle::send_event` sets `immediate_exit` through a second `VcpuFd` made from a dup'd fd, and the kick signal handler only runs a fence. Fake vCPU fds for the same vCPU must share their run state, and `run()` must check `immediate_exit` before blocking and whenever it wakes.
- Restore always requests a realtime clock, so `get_clock` must set `KVM_CLOCK_REALTIME` and a realtime value.

## Decided by the user

- Scope order: host-side lifecycle first (v1), then guest-visible checks piece by piece.
- Approach 1 (in-fork, in-process stand-in guest).
- Work proceeds without a design review; check in after v1.

## Left to the builder

- Exact fake API surface (driven by compile errors), MSR list contents, the reserved guest-memory layout, timer intervals and I/O rates.
