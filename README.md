# rustos

A small, open-source operating system written in Rust.

rustos is aiming for Linux ABI compatibility (run unmodified Linux binaries such as busybox/musl), a monolithic kernel, and fast boot. The kernel boots with [Limine](https://github.com/limine-bootloader/limine) (UEFI + BIOS) and is developed QEMU-first.

> Status: early/active development; x86_64 is the primary target and aarch64 has an MVP UEFI boot path. Interfaces and internals change frequently.

## Goals

- **Linux ABI compatible**: run unmodified Linux userspace binaries (syscall numbers/errno/ELF/auxv/stack layout), with dynamic linking and shell/scripts as the project matures.
- **Monolithic kernel** in Rust.
- **Multi-arch**: x86_64 first, then aarch64 and riscv64 (same codebase behind `kernel/src/arch/`).
- **Fast boot**: boot time is measured by `cargo xtask test` (QEMU start to `/init` start / power-off).

## What works (current snapshot)

- Limine boot (UEFI + BIOS), GDT/IDT/exceptions, PMM/paging/heap, APIC timer.
- IRQ-safe locking, kernel threads, preemptive round-robin scheduler, SMP (Limine MP) + ACPI poweroff/reboot.
- User mode, Linux syscalls, ELF loader (static PIE and dynamic via `ld.so`), `fork/execve` (shebang), `wait4`, fd table, pipes.
- Signals, tty/job control; interactive `busybox sh` runs `/init` from a cpio initramfs.
- Writable rootfs/tmpfs, `mount/umount`, devtmpfs, procfs, sysfs stub.
- Demand paging (lazy anon/file faults, zero page, CoW fork, mmap file cache), overcommit/OOM handling.
- Storage: PCI ECAM + MSI-X, block layer (GPT/MBR), virtio-blk, AHCI, NVMe; ext2/3 rw, ext4 ro, FAT32 rw (LFN); root from disk (`root=/dev/vda1`).
- Networking (smoltcp): virtio-net + e1000/e1000e, TCP/UDP/ICMP over IPv4+IPv6, DHCP, SLAAC, routes, AF_UNIX (socketpair, SCM_RIGHTS), netlink (RTNL), `/proc/net`, SIOC* ioctls.
- poll/select/epoll, eventfd/timerfd/signalfd, IRQ-driven wakeups.

## Known gaps (networking, near-term)

- Hop limits are now queued per source (FIFO) so datagrams get the TTL/hop limit they arrived with; still best-effort because smoltcp doesn't expose hop limits to sockets (some cross-socket/drift cases remain possible).
- Netlink route events report `ENOBUFS` on receive when a listener buffer overruns (Linux-style error).
- Netlink multicast groups > 32 are supported via `NETLINK_ADD/DROP_MEMBERSHIP`.
- `/proc/net/ipv6_route` is provided (so `busybox route -A inet6` can read it).

## Known limitations

- **aarch64:** Limine UEFI boot, paging, exceptions, kernel threads and scheduler context switching are working in the MVP smoke test. GIC/timer interrupt-driven scheduling, userland/initramfs, SMP and device parity are still in progress.
- **riscv64:** scaffolding only; boot has not been completed yet.

## Repository layout

- `kernel/` — kernel (`no_std`, x86_64 bare-metal target). Arch-specific code lives under `kernel/src/arch/`.
- `user/hello/` — small Rust/musl userspace test program (`/bin/hello`).
- `rootfs/init` — busybox shell init script exercised by the boot test.
- `xtask/` — host build/run/test tool (`cargo xtask ...`).

## Build / run / test

The kernel is built by `xtask` for its own target (a plain workspace build only touches host tooling).

Prerequisites (host): Rust nightly toolchain (see `rust-toolchain.toml`), `x86_64-unknown-none` target, `x86_64-unknown-linux-musl` (and `x86_64-unknown-linux-gnu` for the dynamic-link test binaries), `qemu-system-x86_64`, `xorriso`, `git`, and a static `busybox` at `/usr/bin/busybox` (plus the host dynamic utilities used by the test). `xtask` fetches Limine binaries automatically.

```sh
# build a bootable ISO
cargo xtask build

# run in QEMU
cargo xtask run

# boot test (BIOS + UEFI) — builds images, drives the console, checks disks, reports boot time
cargo xtask test

# aarch64 MVP: build / boot / smoke test (Limine UEFI on QEMU virt)
cargo xtask run --aarch64
cargo xtask test --aarch64

# options
cargo xtask build --release
cargo xtask test --uefi
cargo xtask test --release
```

On Windows, the repo is typically built/tested via WSL (the commands above run the Linux toolchain/QEMU).

## Roadmap (high level)

- M0 boot, M1 interrupts/paging, M2 scheduler, M3 usermode/syscalls/ELF, M4 busybox sh + VFS, M5 signals/tty/ld.so, M6 tmpfs/procfs/mounts, M7 SMP+ACPI, M8 demand paging/CoW, M9 storage (ext2/3/4/FAT32, virtio-blk/AHCI/NVMe), M10 networking (sockets/smoltcp/netlink) — **in progress/done incrementally**.
- Next up: close remaining networking gaps, then framebuffer console/GUI, then aarch64 + riscv64 bring-up.

## License

Dual-licensed under either of:

- Apache License, Version 2.0 (`LICENSE-APACHE` or http://www.apache.org/licenses/LICENSE-2.0)
- MIT license (`LICENSE-MIT` or http://opensource.org/licenses/MIT)

at your option.
