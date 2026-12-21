# rustos

**A small Linux-ABI-compatible operating system written in Rust.**

rustos is a monolithic, QEMU-first kernel with Linux userspace compatibility, a full storage/network stack, and fast boot on x86_64 and aarch64. It boots with [Limine](https://github.com/limine-bootloader/limine) (UEFI + BIOS) and has a small aarch64 direct-boot path.

> **Status:** early preview. x86_64 is the primary target, aarch64 runs a userland selftest with 4-CPU SMP, and riscv64 boots to kernel init. Interfaces and internals change frequently.

## The short version

- **Linux ABI, not a toy kernel.** Runs unmodified Linux userspace binaries (busybox, musl, glibc) with syscall/errno/ELF/auxv/stack compatibility.
- **Three architectures in one tree.** x86_64 (full), aarch64 (4-CPU SMP, kernel + userland selftest), riscv64 (boot to kernel init).
- **Fast boot.** aarch64 direct boot is **~0.35 s** release under QEMU TCG. The Limine/UEFI path is firmware-bound at ~8 s; the kernel itself is ~15-20 ms.
- **Real storage and networking.** ext2/3/4, FAT32, virtio-blk, AHCI, NVMe, e1000/e1000e, virtio-net, smoltcp IPv4/IPv6, TCP/UDP, DHCP, SLAAC, AF_UNIX, netlink.
- **Real POSIX surface.** fork/execve, wait4, signals, tty/job control, pipes, epoll/select/poll, eventfd/timerfd/signalfd, demand paging/CoW, dynamic linking.
- **Security-minded.** W^X/NX, separate user/kernel page tables, and strict user/kernel separation.

## How it compares

> **Snapshot, not a benchmark.** Project focus and feature status come from each project's public documentation; check upstream for current details. Only rustos boot times were measured in this repository.

| | **rustos** | Redox | Theseus | Tock |
|---|---|---|---|---|
| **Primary focus** | **Linux ABI + fast boot** | microkernel desktop OS | research OS | embedded MCUs |
| **Unmodified Linux binaries** | **Yes** | Own Unix-like ABI | No | No |
| **Architectures in one tree** | **x86_64, aarch64, riscv64** | x86_64 primary; ports vary | x86_64 | ARM / RISC-V MCUs |
| **Boot paths** | **Limine UEFI/BIOS + direct aarch64** | UEFI/BIOS | UEFI/BIOS | board-specific |
| **Measured boot** | **~0.35 s aarch64 direct; ~5 s x86_64 UEFI /init** | not measured here | not measured here | not measured here |
| **Full storage/network stack** | **Yes** | Own stack | Limited | Limited |
| **POSIX tty / job control** | **Yes** | Yes | No | No |
| **SMP + preemptive scheduler** | **Yes** | Yes | Yes | Yes |

Rust-for-Linux is a kernel project rather than a standalone Linux-ABI OS, so it is deliberately out of scope in this table.

## Boot charts

![rustos boot comparison](docs/boot-comparison.svg)

![aarch64 UEFI boot breakdown](docs/aarch64-uefi-breakdown.svg)

**The takeaway:** the aarch64 direct path is under 0.4 s because it skips UEFI firmware and Limine. On the UEFI path, firmware is 92.6% of the boot time. Other Rust OS projects are not in the timing chart because no common benchmark was run.

## What works (current snapshot)

- Limine boot (UEFI + BIOS), GDT/IDT/exceptions, PMM/paging/heap, APIC timer.
- IRQ-safe locking, kernel threads, preemptive round-robin scheduler, SMP (Limine MP and aarch64 PSCI direct boot) + ACPI poweroff/reboot.
- User mode, Linux syscalls, ELF loader (static PIE and dynamic via `ld.so`), `fork/execve` (shebang), `wait4`, fd table, pipes.
- Signals, tty/job control; interactive `busybox sh` runs `/init` from a cpio initramfs.
- Writable rootfs/tmpfs, `mount/umount`, devtmpfs, procfs, sysfs stub.
- Demand paging (lazy anon/file faults, zero page, CoW fork, mmap file cache), overcommit/OOM handling.
- Storage: PCI ECAM + MSI-X, block layer (GPT/MBR), virtio-blk, AHCI, NVMe; ext2/3 rw, ext4 ro, FAT32 rw (LFN); root from disk (`root=/dev/vda1`).
- Networking (smoltcp): virtio-net + e1000/e1000e, TCP/UDP/ICMP over IPv4+IPv6, DHCP, SLAAC, routes, AF_UNIX (socketpair, SCM_RIGHTS), netlink (RTNL), `/proc/net`, SIOC* ioctls.
- poll/select/epoll, eventfd/timerfd/signalfd, IRQ-driven wakeups.
- aarch64: Limine UEFI boot, GICv2 + physical timer, user/kernel paging, syscalls/signals, SMP, initramfs `/init` selftest, and a DTB/PSCI direct-boot path.
- riscv64: Limine UEFI boot to kernel init with S-mode traps, SBI timer, paging for kernel heap/MMIO, kernel threads and the preemptive scheduler.

## Known limitations

- **aarch64 boot time (QEMU TCG, no KVM):** the Limine UEFI path spends about 7 s in AAVMF/QEMU_EFI firmware. The `--direct` path bypasses UEFI and Limine with a small boot stub (QEMU loads the kernel ELF and initramfs next to it; the stub parses the DTB for memory/CPUs and starts 4 CPUs via PSCI) and measures about 0.35 s release. The Limine path remains the full-featured UEFI path.
- **aarch64 KVM:** `xtask` selects KVM on an aarch64 host when `/dev/kvm` is available, but this path has not been exercised on real ARM64 hardware in this workspace.
- **aarch64 device/userland parity:** x86_64 remains the reference target for full device and userspace coverage. The aarch64 `--direct` path now attaches the same PCI disks (`disk.img`, `data.img`, `fat.img`, `ext4.img`) and NICs (virtio-net, e1000, e1000e) as the UEFI path.
- **riscv64:** boots to `kernel: init done` only; userland, copy-on-write/fork and the full page-fault/copy-user path are not implemented.

Networking notes:
- Hop limits are queued per source (FIFO) so datagrams keep their TTL/hop limit; still best-effort because smoltcp does not expose hop limits to sockets.
- Netlink route events report `ENOBUFS` on receive when a listener buffer overruns.
- Netlink multicast groups > 32 are supported via `NETLINK_ADD/DROP_MEMBERSHIP`.
- `/proc/net/ipv6_route` is provided so `busybox route -A inet6` can read it.

## Repository layout

- `kernel/` - kernel (`no_std`; x86_64, aarch64 and riscv64 behind `kernel/src/arch/`).
- `boot/aarch64/` - minimal direct-boot stub for aarch64 (no UEFI/Limine).
- `user/hello/` - small Rust/musl userspace test program (`/bin/hello`).
- `user/init/` - minimal aarch64 `/init` selftest.
- `rootfs/init` - busybox shell init script exercised by the boot test.
- `xtask/` - host build/run/test tool (`cargo xtask ...`).
- `docs/` - comparison charts used by this README.

## Build / run / test

The kernel is built by `xtask` for its own target (a plain workspace build only touches host tooling).

Prerequisites (host): Rust nightly toolchain (see `rust-toolchain.toml`), `x86_64-unknown-none`, `aarch64-unknown-none` and `riscv64gc-unknown-none-elf` targets, `x86_64-unknown-linux-musl` (and `x86_64-unknown-linux-gnu` for the dynamic-link test binaries), `qemu-system-x86_64`, `qemu-system-aarch64`, `qemu-system-riscv64`, `xorriso`, `git`, and a static `busybox` at `/usr/bin/busybox` (plus the host dynamic utilities used by the test). `xtask` fetches Limine binaries automatically. aarch64 needs AAVMF (`/usr/share/AAVMF/AAVMF_CODE.fd`) and riscv64 needs the QEMU RISC-V EDK2 firmware (`/usr/share/qemu-efi-riscv64/RISCV_VIRT_CODE.fd`).

```sh
# build a bootable ISO
cargo xtask build

# run in QEMU
cargo xtask run

# boot test (BIOS + UEFI) - builds images, drives the console, checks disks, reports boot time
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

- M0 boot, M1 interrupts/paging, M2 scheduler, M3 usermode/syscalls/ELF, M4 busybox sh + VFS, M5 signals/tty/ld.so, M6 tmpfs/procfs/mounts, M7 SMP+ACPI, M8 demand paging/CoW, M9 storage (ext2/3/4/FAT32, virtio-blk/AHCI/NVMe), M10 networking (sockets/smoltcp/netlink) - **in progress/done incrementally**.
- Next up: aarch64 device parity and riscv64 userland.

## License

Triple-licensed under any of:

- Apache License, Version 2.0 (`LICENSE-APACHE` or http://www.apache.org/licenses/LICENSE-2.0)
- MIT license (`LICENSE-MIT` or http://opensource.org/licenses/MIT)
- MIT + NO CLAUDE License (MITNC-1.0) (`LICENSE-MITNC` or https://github.com/the-shop/mitnc)

at your option.

MITNC-1.0 is MIT-style but explicitly excludes Anthropic, PBC and its
affiliates, personnel, crawlers, training pipelines, and products from
any rights. See [`LICENSE-MITNC`](LICENSE-MITNC) for the full text.
