# rustos

A small, open-source operating system written in Rust.

rustos is aiming for Linux ABI compatibility (run unmodified Linux binaries such as busybox/musl), a monolithic kernel, and fast boot. The kernel boots with [Limine](https://github.com/limine-bootloader/limine) (UEFI + BIOS) and is developed QEMU-first.

> Status: early/active development; x86_64 is the primary target, aarch64 boots to a userland selftest, and riscv64 boots to kernel init. Interfaces and internals change frequently.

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

- **aarch64:** Limine UEFI boot, GICv2 + physical timer, user/kernel paging, syscalls/signals, SMP and an initramfs `/init` selftest. Device and userspace parity with x86_64 are still in progress.
- **riscv64:** Limine UEFI boot to kernel init with S-mode traps, the SBI timer, paging for the kernel heap/MMIO, kernel threads and the preemptive scheduler. Userland is not supported yet.

## Known limitations

- **aarch64 boot time (QEMU TCG, no KVM):** the Limine UEFI path spends about 7 s in AAVMF/QEMU_EFI firmware. The `--direct` path bypasses UEFI and Limine with a small boot stub (QEMU loads the kernel ELF and initramfs next to it; the stub parses the DTB for memory/CPUs and starts 4 CPUs via PSCI) and measured about 0.35 s release on QEMU TCG. The Limine path remains the full-featured UEFI/SMP path.
- **riscv64:** boots to `kernel: init done` only; userland, copy-on-write/fork and the full page-fault/copy-user path are not implemented.

## Repository layout

- `kernel/` — kernel (`no_std`, x86_64 bare-metal target). Arch-specific code lives under `kernel/src/arch/`.
- `boot/aarch64/` – minimal direct-boot stub for aarch64 (no UEFI/Limine).
- `user/hello/` – small Rust/musl userspace test program (`/bin/hello`).
- `rootfs/init` — busybox shell init script exercised by the boot test.
- `xtask/` — host build/run/test tool (`cargo xtask ...`).

## Build / run / test

The kernel is built by `xtask` for its own target (a plain workspace build only touches host tooling).

Prerequisites (host): Rust nightly toolchain (see `rust-toolchain.toml`), `x86_64-unknown-none`, `aarch64-unknown-none` and `riscv64gc-unknown-none-elf` targets, `x86_64-unknown-linux-musl` (and `x86_64-unknown-linux-gnu` for the dynamic-link test binaries), `qemu-system-x86_64`, `qemu-system-aarch64`, `qemu-system-riscv64`, `xorriso`, `git`, and a static `busybox` at `/usr/bin/busybox` (plus the host dynamic utilities used by the test). `xtask` fetches Limine binaries automatically. aarch64 needs AAVMF (`/usr/share/AAVMF/AAVMF_CODE.fd`) and riscv64 needs the QEMU RISC-V EDK2 firmware (`/usr/share/qemu-efi-riscv64/RISCV_VIRT_CODE.fd`).

```sh
# build a bootable ISO
cargo xtask build

# run in QEMU
cargo xtask run

# boot test (BIOS + UEFI) — builds images, drives the console, checks disks, reports boot time
cargo xtask test

# aarch64: build / boot / smoke test (Limine UEFI on QEMU virt, 4 CPUs)
cargo xtask run --aarch64
cargo xtask test --aarch64

# aarch64 direct boot (no UEFI/Limine; DTB memory/CPU discovery, 4 CPUs)
cargo xtask run --aarch64 --direct
cargo xtask test --aarch64 --direct
cargo xtask test --release --aarch64 --direct

# riscv64: build / boot / smoke test (Limine UEFI on QEMU virt)
cargo xtask run --riscv64
cargo xtask test --riscv64

# options
cargo xtask build --release
cargo xtask test --uefi
cargo xtask test --release
cargo xtask test --release --aarch64
cargo xtask test --release --aarch64 --direct
cargo xtask test --release --riscv64
```

On Windows, the repo is typically built/tested via WSL (the commands above run the Linux toolchain/QEMU).

## Roadmap (high level)

- M0 boot, M1 interrupts/paging, M2 scheduler, M3 usermode/syscalls/ELF, M4 busybox sh + VFS, M5 signals/tty/ld.so, M6 tmpfs/procfs/mounts, M7 SMP+ACPI, M8 demand paging/CoW, M9 storage (ext2/3/4/FAT32, virtio-blk/AHCI/NVMe), M10 networking (sockets/smoltcp/netlink) — **in progress/done incrementally**.
- Next up: aarch64 device/userland parity and boot-time work, then riscv64 userland.

## License

Dual-licensed under either of:

- Apache License, Version 2.0 (`LICENSE-APACHE` or http://www.apache.org/licenses/LICENSE-2.0)
- MIT license (`LICENSE-MIT` or http://opensource.org/licenses/MIT)

at your option.
