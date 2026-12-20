//! Host build tool: `cargo xtask <build|run|test> [--release] [--uefi]`.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use std::{env, fs, thread};

/// Target for user programs: ordinary static Linux binaries.
const USER_TARGET: &str = "x86_64-unknown-linux-musl";
/// The same programs dynamically linked against the host's glibc, as most distro binaries are.
const GLIBC_TARGET: &str = "x86_64-unknown-linux-gnu";
const LIMINE_TAG: &str = "v11.4.1-binary";
const LIMINE_REPO: &str = "https://github.com/limine-bootloader/limine.git";
const OVMF: &str = "/usr/share/ovmf/OVMF.fd";
/// Static busybox from the host (Debian/Ubuntu package busybox-static), unmodified.
const BUSYBOX: &str = "/usr/bin/busybox";
/// Dynamically linked host programs (GNU coreutils), copied with their shared libraries and
/// ld.so to test dynamic linking.
const DYNAMIC: &[&str] = &["/usr/bin/cat", "/usr/bin/ls"];
/// What the boot test types on the console, each once a line containing the trigger has
/// appeared and a short pause has passed (so the shell has started the command before ^C
/// or ^Z). Text after ^C waits for its echo: typed at once, the dying foreground program
/// could read it first, as on Linux. Drives the interactive shell /init ends in: line input, ^C and ^Z on foreground
/// jobs, `fg`, and finally `poweroff -f`, which produces BOOT_OK and must make QEMU exit.
const CONSOLE_SCRIPT: &[(&str, &str)] = &[
    (
        "starting an interactive shell",
        "read -r x; echo \"got [$x]\"\n",
    ),
    ("got [$x]", "hello tty\n"),
    ("got [hello tty]", "echo c$((1+1))c; /usr/bin/cat\n"),
    ("c2c", "\x03"),
    ("^C", "echo back $((1+1))\n"),
    ("back 2", "echo z$((1+1))z; /usr/bin/cat\n"),
    ("z2z", "\x1a"),
    ("Stopped", "fg\n"),
    ("usr/bin/cat", "meow\n"),
    ("meow", "\x03"),
    ("^C", "echo $((6*7))\n"),
    ("42", "poweroff -f\n"),
];
/// First line /init prints: the boot time reported is QEMU start to here.
const USER_STARTED: &str = "init: busybox sh running";
/// Printed by the kernel when the shell /init ends in runs `poweroff -f`.
const BOOT_OK: &str = "reboot: Power down";
/// Root disk size, and its ext2 partition's (from 1 MiB, leaving room for the backup GPT).
const DISK_MB: u64 = 64;
const PART_MB: u64 = 62;
const FAT_MB: u64 = 48;
/// For the whole test, QEMU start to power-off: it only catches hangs (boot time is
/// reported separately), so it allows for emulation and a busy host.
const BOOT_TIMEOUT: Duration = Duration::from_secs(120);

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

fn main() {
    if let Err(e) = try_main() {
        eprintln!("xtask: {e}");
        std::process::exit(1);
    }
}

#[derive(Clone, Copy)]
enum Arch {
    X86_64,
    Aarch64,
    Riscv64,
}

impl Arch {
    fn target(self) -> &'static str {
        match self {
            Arch::X86_64 => "x86_64-unknown-none",
            Arch::Aarch64 => "aarch64-unknown-none",
            Arch::Riscv64 => "riscv64gc-unknown-none-elf",
        }
    }
    fn iso_name(self) -> &'static str {
        match self {
            Arch::X86_64 => "os-x86_64.iso",
            Arch::Aarch64 => "os-aarch64.iso",
            Arch::Riscv64 => "os-riscv64.iso",
        }
    }
    fn boot_efi(self) -> &'static str {
        match self {
            Arch::X86_64 => "BOOTX64.EFI",
            Arch::Aarch64 => "BOOTAA64.EFI",
            Arch::Riscv64 => "BOOTRISCV64.EFI",
        }
    }
}

fn try_main() -> Result {
    let args: Vec<String> = env::args().skip(1).collect();
    let release = args.iter().any(|a| a == "--release");
    let uefi = args.iter().any(|a| a == "--uefi");
    let direct = args.iter().any(|a| a == "--direct");
    let arch = if args.iter().any(|a| a == "--aarch64") {
        Arch::Aarch64
    } else if args.iter().any(|a| a == "--riscv64") {
        Arch::Riscv64
    } else {
        Arch::X86_64
    };
    if direct && !matches!(arch, Arch::Aarch64) {
        return Err("--direct requires --aarch64".into());
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    match args.first().map(String::as_str) {
        Some("build") => build(release, arch, direct).map(drop),
        Some("run") => {
            let image = build(release, arch, direct)?;
            if direct {
                populate_disks(image.parent().unwrap(), root)?;
            }
            if matches!(arch, Arch::X86_64) {
                fresh_disks(&image)?;
                host_servers()?;
            }
            let mut q = if direct {
                qemu_direct(&image)
            } else {
                qemu(&image, uefi, arch)
            };
            sh(&mut q)
        }
        Some("test") => {
            let image = build(release, arch, direct)?;
            if direct {
                populate_disks(image.parent().unwrap(), root)?;
            }
            if matches!(arch, Arch::Aarch64) {
                boot_smoke_aarch64(&image, direct)
            } else if matches!(arch, Arch::Riscv64) {
                boot_smoke_riscv64(&image)
            } else {
                host_servers()?;
                boot_test(&image)
            }
        }
        _ => Err(
            "usage: cargo xtask <build|run|test> [--release] [--uefi] [--direct] [--aarch64|--riscv64]"
                .into(),
        ),
    }
}

/// Packs one file into a cpio "newc" archive with mode 0755, as `/init`.
fn newc_initramfs(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut entry = |name: &[u8], mode: u32, body: &[u8], ino: u32| {
        let mut h = Vec::from(*b"070701");
        for f in [
            ino,
            mode,
            0,
            0,
            1,
            0,
            body.len() as u32,
            0,
            0,
            0,
            0,
            name.len() as u32,
            0,
        ] {
            h.extend_from_slice(format!("{f:08x}").as_bytes());
        }
        out.extend(h);
        out.extend_from_slice(name);
        out.resize(out.len().next_multiple_of(4), 0);
        out.extend_from_slice(body);
        out.resize(out.len().next_multiple_of(4), 0);
    };
    entry(b"init\0", 0o100_755, data, 1);
    entry(b"TRAILER!!!\0", 0, &[], 0);
    out
}

fn sh(cmd: &mut Command) -> Result {
    let status = cmd
        .status()
        .map_err(|e| format!("{:?}: {e}", cmd.get_program()))?;
    if !status.success() {
        return Err(format!("{cmd:?} failed: {status}").into());
    }
    Ok(())
}

/// Builds the kernel and /init and packs them into a bootable ISO (or the
/// aarch64 direct-boot ELF when `direct` is set).
fn build(release: bool, arch: Arch, direct: bool) -> Result<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let target = root.join("target");

    let cargo_bin = env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let mut cargo = Command::new(&cargo_bin);
    cargo
        .current_dir(root)
        .args(["build", "-p", "kernel", "--target", arch.target()]);
    if release {
        cargo.arg("--release");
    }
    sh(&mut cargo)?;
    let kernel = target
        .join(arch.target())
        .join(if release { "release" } else { "debug" })
        .join("kernel");
    if matches!(arch, Arch::X86_64) {
        sh(Command::new(&cargo_bin).current_dir(root).args([
            "build",
            "-q",
            "-p",
            "hello",
            "--release",
            "--target",
            USER_TARGET,
            "--target",
            GLIBC_TARGET,
        ]))?;
    }
    let initramfs = if matches!(arch, Arch::Aarch64) {
        sh(Command::new(&cargo_bin).current_dir(root).args([
            "build",
            "-q",
            "-p",
            "init-aarch64",
            "--release",
            "--target",
            arch.target(),
        ]))?;
        let init = target.join(arch.target()).join("release/init-aarch64");
        let path = target.join("initramfs-aarch64.cpio");
        fs::write(&path, newc_initramfs(&fs::read(init)?))?;
        Some(path)
    } else {
        None
    };

    if direct {
        let initramfs = initramfs.as_ref().unwrap();
        let cpio = fs::read(initramfs)?;
        let mut load = Vec::with_capacity(8 + cpio.len());
        load.extend_from_slice(&(cpio.len() as u64).to_le_bytes());
        load.extend_from_slice(&cpio);
        let profile_dir = kernel.parent().unwrap();
        fs::write(profile_dir.join("initramfs.bin"), load)?;
        let mut stub = Command::new(&cargo_bin);
        stub.current_dir(root).args([
            "build",
            "-q",
            "-p",
            "boot-aarch64",
            "--target",
            "aarch64-unknown-none",
            "--release",
        ]);
        sh(&mut stub)?;
        let stub = target.join("aarch64-unknown-none/release/boot-aarch64");
        if release {
            return Ok(stub);
        }
        let result = profile_dir.join("boot-aarch64");
        fs::copy(&stub, &result)?;
        return Ok(result);
    }

    // Directory name carries the tag, so bumping LIMINE_TAG refetches.
    let limine = target.join(format!("limine-{LIMINE_TAG}"));
    if !limine.join("limine").exists() {
        let _ = fs::remove_dir_all(&limine);
        sh(Command::new("git")
            .args([
                "-c",
                "advice.detachedHead=false",
                "clone",
                "--quiet",
                "--depth=1",
                "--branch",
                LIMINE_TAG,
                LIMINE_REPO,
            ])
            .arg(&limine))?;
        sh(Command::new("make").arg("-s").arg("-C").arg(&limine))?;
    }

    let iso_root = target.join("iso_root");
    let _ = fs::remove_dir_all(&iso_root);
    let boot = iso_root.join("boot/limine");
    let efi = iso_root.join("EFI/BOOT");
    fs::create_dir_all(&boot)?;
    fs::create_dir_all(&efi)?;
    fs::copy(&kernel, iso_root.join("boot/kernel"))?;
    let conf = match arch {
        Arch::Aarch64 => "xtask/limine-aarch64.conf",
        Arch::Riscv64 => "xtask/limine-riscv64.conf",
        _ => "xtask/limine.conf",
    };
    fs::copy(root.join(conf), boot.join("limine.conf"))?;
    for f in [
        "limine-bios.sys",
        "limine-bios-cd.bin",
        "limine-uefi-cd.bin",
    ] {
        let src = limine.join(f);
        if src.exists() {
            fs::copy(src, boot.join(f))?;
        }
    }
    fs::copy(limine.join(arch.boot_efi()), efi.join(arch.boot_efi()))?;

    let iso = target.join(arch.iso_name());
    match arch {
        Arch::X86_64 => {
            sh(Command::new("xorriso")
                .args(["-as", "mkisofs", "-quiet", "-R", "-r", "-J"])
                .args([
                    "-b",
                    "boot/limine/limine-bios-cd.bin",
                    "-no-emul-boot",
                    "-boot-load-size",
                    "4",
                    "-boot-info-table",
                ])
                .args(["-hfsplus", "-apm-block-size", "2048"])
                .args([
                    "--efi-boot",
                    "boot/limine/limine-uefi-cd.bin",
                    "-efi-boot-part",
                    "--efi-boot-image",
                ])
                .arg("--protective-msdos-label")
                .arg(&iso_root)
                .arg("-o")
                .arg(&iso))?;
            sh(Command::new(limine.join("limine"))
                .arg("bios-install")
                .arg("--quiet")
                .arg(&iso))?;
            let hello = target.join(USER_TARGET).join("release/hello");
            let glibc_hello = target.join(GLIBC_TARGET).join("release/hello");
            root_tree(&target.join("rootdir"), root, &hello, &glibc_hello)?;
        }
        Arch::Aarch64 => {
            fs::copy(
                initramfs.as_ref().unwrap(),
                iso_root.join("boot/initramfs.cpio"),
            )?;
            // UEFI-only ISO for QEMU virt.
            sh(Command::new("xorriso")
                .args(["-as", "mkisofs", "-quiet", "-R", "-r", "-J"])
                .args(["-hfsplus", "-apm-block-size", "2048"])
                .args([
                    "--efi-boot",
                    "boot/limine/limine-uefi-cd.bin",
                    "-efi-boot-part",
                    "--efi-boot-image",
                ])
                .arg("--protective-msdos-label")
                .arg(&iso_root)
                .arg("-o")
                .arg(&iso))?;
        }
        Arch::Riscv64 => {
            // UEFI-only ISO for QEMU virt.
            sh(Command::new("xorriso")
                .args(["-as", "mkisofs", "-quiet", "-R", "-r", "-J"])
                .args(["-hfsplus", "-apm-block-size", "2048"])
                .args([
                    "--efi-boot",
                    "boot/limine/limine-uefi-cd.bin",
                    "-efi-boot-part",
                    "--efi-boot-image",
                ])
                .arg("--protective-msdos-label")
                .arg(&iso_root)
                .arg("-o")
                .arg(&iso))?;
        }
    }
    Ok(iso)
}

/// New disk images (next to the ISO), so every boot starts from the same state.
fn fresh_disks(iso: &Path) -> Result {
    let target = iso.parent().unwrap();
    root_disk(&target.join("disk.img"), &target.join("rootdir"))?;
    data_disk(&target.join("data.img"), &target.join("datadir"))?;
    fat_disk(&target.join("fat.img"))?;
    ext4_disk(&target.join("ext4.img"), &target.join("rootdir/bin/hello"))
}

/// Populate direct-boot disk images with real filesystems, matching what
/// `fresh_disks` creates for the Limine UEFI path. Direct boot gets the same
/// attached devices: ext2 root and data disks, a FAT32 disk, and an ext4 disk,
/// all holding files the kernel can mount and read.
fn populate_disks(dir: &Path, root: &Path) -> Result {
    // Minimal root tree: busybox + init script, like the x86_64 root disk but
    // without the x86-only hello/glibc binaries.
    let rootdir = dir.join("direct-root");
    let _ = fs::remove_dir_all(&rootdir);
    fs::create_dir_all(rootdir.join("bin"))?;
    fs::create_dir_all(rootdir.join("sbin"))?;
    fs::copy(BUSYBOX, rootdir.join("bin/busybox"))
        .map_err(|e| format!("{BUSYBOX}: {e} (install the busybox-static package)"))?;
    fs::set_permissions(
        rootdir.join("bin/busybox"),
        fs::Permissions::from_mode(0o755),
    )?;
    fs::copy(root.join("rootfs/init"), rootdir.join("sbin/init"))?;
    fs::set_permissions(rootdir.join("sbin/init"), fs::Permissions::from_mode(0o755))?;
    let list = Command::new(BUSYBOX).arg("--list").output()?;
    for applet in String::from_utf8(list.stdout)?.lines() {
        if applet != "busybox" {
            let _ = symlink("busybox", rootdir.join("bin").join(applet));
        }
    }

    root_disk(&dir.join("disk.img"), &rootdir)?;
    data_disk(&dir.join("data.img"), &dir.join("direct-data"))?;
    fat_disk(&dir.join("fat.img"))?;
    ext4_disk(&dir.join("ext4.img"), Path::new(BUSYBOX))?;
    Ok(())
}

/// Root filesystem tree: /sbin/init (the test script), busybox with a symlink per applet
/// in /bin, the hello test program (static, and dynamic as hello-glibc), and the DYNAMIC
/// programs, with the libraries `ldd` lists for the dynamic ones at the same paths.
fn root_tree(dir: &Path, root: &Path, hello: &Path, glibc_hello: &Path) -> Result {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let _ = fs::remove_dir_all(dir);
    for d in ["bin", "sbin", "dev", "proc", "sys", "tmp", "mnt", "etc"] {
        fs::create_dir_all(dir.join(d))?;
    }
    // The DNS servers DHCP learned, as Linux's ip=dhcp leaves them.
    symlink("../proc/net/pnp", dir.join("etc/resolv.conf"))?;
    fs::set_permissions(dir.join("tmp"), fs::Permissions::from_mode(0o1777))?;
    fs::copy(root.join("rootfs/init"), dir.join("sbin/init"))?;
    // Executable whatever the checkout kept (git on Windows records no modes).
    fs::set_permissions(dir.join("sbin/init"), fs::Permissions::from_mode(0o755))?;
    fs::copy(BUSYBOX, dir.join("bin/busybox"))
        .map_err(|e| format!("{BUSYBOX}: {e} (install the busybox-static package)"))?;
    fs::copy(hello, dir.join("bin/hello"))?;
    fs::copy(glibc_hello, dir.join("bin/hello-glibc"))?;
    let list = Command::new(BUSYBOX).arg("--list").output()?;
    for applet in String::from_utf8(list.stdout)?.lines() {
        if applet != "busybox" {
            symlink("busybox", dir.join("bin").join(applet))?;
        }
    }
    let mut files: std::collections::BTreeSet<_> = DYNAMIC.iter().map(|p| p.to_string()).collect();
    for program in DYNAMIC.iter().map(Path::new).chain([glibc_hello]) {
        let ldd = Command::new("ldd").arg(program).output()?;
        // Lines are "name => /path (addr)" or "/path (addr)"; vdso has no path.
        for line in String::from_utf8(ldd.stdout)?.lines() {
            let path = line.split("=>").last().unwrap().split_whitespace().next();
            files.extend(path.filter(|p| p.starts_with('/')).map(String::from));
        }
    }
    for path in files {
        let to = dir.join(&path[1..]);
        fs::create_dir_all(to.parent().unwrap())?;
        fs::copy(&path, to)?; // follows symlinks
    }
    Ok(())
}

/// Root disk: a GPT whose one partition (from 1 MiB) is an ext2 filesystem holding `tree`.
fn root_disk(path: &Path, tree: &Path) -> Result {
    fs::File::create(path)?.set_len(DISK_MB << 20)?;
    let mut sfdisk = Command::new("sfdisk")
        .args(["-q", "-X", "gpt"])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()?;
    sfdisk.stdin.take().unwrap().write_all(b",,L\n")?;
    if !sfdisk.wait()?.success() {
        return Err("sfdisk failed".into());
    }
    sh(Command::new("mke2fs")
        .args([
            "-q",
            "-F",
            "-t",
            "ext2",
            "-E",
            "offset=1048576,root_owner=0:0",
            "-d",
        ])
        .arg(tree)
        .arg(path)
        .arg(format!("{}k", PART_MB << 10)))
}

/// A whole-disk ext2 filesystem (no partition table) for mount tests.
fn data_disk(path: &Path, dir: &Path) -> Result {
    let _ = fs::remove_dir_all(dir);
    fs::create_dir_all(dir)?;
    fs::write(dir.join("hello.txt"), "hello from ext2\n")?;
    let _ = fs::remove_file(path);
    sh(Command::new("mke2fs")
        .args(["-q", "-F", "-t", "ext2", "-E", "root_owner=0:0", "-d"])
        .arg(dir)
        .arg(path)
        .arg("8M"))
}

/// A FAT32 disk: an MBR whose one partition (from 1 MiB) holds files with long names.
fn fat_disk(path: &Path) -> Result {
    let _ = fs::remove_file(path);
    fs::File::create(path)?.set_len(FAT_MB << 20)?;
    let mut sfdisk = Command::new("sfdisk")
        .args(["-q", "-X", "dos"])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()?;
    sfdisk.stdin.take().unwrap().write_all(b",,c\n")?;
    if !sfdisk.wait()?.success() {
        return Err("sfdisk failed".into());
    }
    sh(Command::new("mkfs.vfat")
        .args(["-F", "32", "--offset", "2048", "-n", "RUSTOS"])
        .arg(path)
        .stdout(Stdio::null()))?;
    let dir = path.with_extension("d");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("Docs"))?;
    fs::write(dir.join("hello.txt"), "hello from fat\n")?;
    fs::write(dir.join("Long File Name.txt"), "long name\n")?;
    fs::write(dir.join("Docs/readme.md"), "docs\n")?;
    let image = format!("{}@@1M", path.display());
    for f in ["hello.txt", "Long File Name.txt", "Docs"] {
        sh(Command::new("mcopy")
            .args(["-s", "-i", &image])
            .arg(dir.join(f))
            .arg("::/"))?;
    }
    Ok(())
}

/// A whole-disk ext4 filesystem with a program on it, mounted read-only by the kernel.
fn ext4_disk(path: &Path, hello: &Path) -> Result {
    let dir = path.with_extension("d");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("bin"))?;
    fs::write(dir.join("hello.txt"), "hello from ext4\n")?;
    fs::copy(hello, dir.join("bin/hello"))?;
    fs::copy(BUSYBOX, dir.join("big.bin"))?;
    let _ = fs::remove_file(path);
    sh(Command::new("mke2fs")
        .args(["-q", "-F", "-t", "ext4", "-E", "root_owner=0:0", "-d"])
        .arg(&dir)
        .arg(path)
        .arg("32M"))
}

/// After a boot test: the filesystems must be consistent and hold what /init wrote.
fn check_disks(target: &Path) -> Result {
    use std::os::unix::fs::FileExt;
    let disk = fs::File::open(target.join("disk.img"))?;
    let mut part = vec![0; (PART_MB << 20) as usize];
    disk.read_exact_at(&mut part, 1 << 20)?;
    let root = target.join("root.ext2");
    fs::write(&root, part)?;
    for img in [&root, &target.join("data.img")] {
        let out = Command::new("e2fsck").arg("-fn").arg(img).output()?;
        if !out.status.success() {
            return Err(format!(
                "e2fsck {}: {}{}",
                img.display(),
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
            .into());
        }
    }
    let cat = |img: &Path, file: &str| -> Result<Vec<u8>> {
        let out = Command::new("debugfs")
            .args(["-R", &format!("cat {file}")])
            .arg(img)
            .stderr(Stdio::null())
            .output()?;
        Ok(out.stdout)
    };
    if cat(&root, "/written-by-rustos")? != b"persisted\n" {
        return Err("/written-by-rustos missing on the root disk".into());
    }
    if cat(&root, "/big.bin")? != fs::read(BUSYBOX)? {
        return Err("/big.bin on the root disk differs from busybox".into());
    }
    if cat(&target.join("data.img"), "/new/file.txt")? != b"data disk\n" {
        return Err("/new/file.txt missing on the data disk".into());
    }
    let out = Command::new("e2fsck")
        .arg("-fn")
        .arg(target.join("ext4.img"))
        .output()?;
    if !out.status.success() {
        return Err(format!("e2fsck ext4.img: {}", String::from_utf8_lossy(&out.stdout)).into());
    }
    // The FAT partition, from 1 MiB to the end.
    let fat = target.join("fat.part");
    fs::write(&fat, &fs::read(target.join("fat.img"))?[1 << 20..])?;
    let out = Command::new("fsck.vfat").arg("-n").arg(&fat).output()?;
    if !out.status.success() {
        return Err(format!(
            "fsck.vfat: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    let mtype = |file: &str| -> Result<Vec<u8>> {
        Ok(Command::new("mtype")
            .arg("-i")
            .arg(&fat)
            .arg(format!("::{file}"))
            .output()?
            .stdout)
    };
    if mtype("/keep/Mixed Case.txt")? != b"fat data\n"
        || mtype("/keep/Docs2/readme.md")? != b"docs\n"
    {
        return Err("files written to the FAT disk are missing".into());
    }
    println!("disks: e2fsck and fsck.vfat clean, written files intact");
    Ok(())
}

/// KVM works for aarch64 guests only on an aarch64 host.
fn aarch64_kvm() -> bool {
    env::consts::ARCH == "aarch64" && Path::new("/dev/kvm").exists()
}

/// Boots an aarch64 direct-boot ELF under QEMU without UEFI or Limine.
fn qemu_direct(elf: &Path) -> Command {
    let mut q = Command::new("qemu-system-aarch64");
    q.args([
        "-M",
        "virt",
        "-cpu",
        "cortex-a57",
        "-smp",
        "4",
        "-m",
        "512M",
        "-nographic",
        "-serial",
        "mon:stdio",
        "-no-reboot",
        "-accel",
        "tcg",
    ]);
    let dir = elf.parent().unwrap();
    let kernel = dir.join("kernel");
    let initramfs = dir.join("initramfs.bin");
    q.arg("-device").arg(format!(
        "loader,file={},addr=0x45000000,force-raw=on",
        kernel.display()
    ));
    q.arg("-device").arg(format!(
        "loader,file={},addr=0x41000000,force-raw=on",
        initramfs.display()
    ));
    // Device parity with the Limine UEFI path: PCI disks and NICs.
    for (i, name) in ["disk.img", "data.img"].iter().enumerate() {
        let disk = dir.join(name);
        q.arg("-drive").arg(format!(
            "file={},if=none,format=raw,id=vd{i}",
            disk.display()
        ));
        q.args(["-device", &format!("virtio-blk-pci,drive=vd{i}")]);
    }
    let disk = |name: &str, id: &str| {
        let file = dir.join(name);
        format!("file={},if=none,format=raw,id={id}", file.display())
    };
    q.args([
        "-device",
        "ahci,id=ahci0",
        "-drive",
        &disk("fat.img", "fatdisk"),
    ]);
    q.args(["-device", "ide-hd,drive=fatdisk,bus=ahci0.0"]);
    q.args([
        "-drive",
        &disk("ext4.img", "nvmedisk"),
        "-device",
        "nvme,serial=rustos,drive=nvmedisk",
    ]);
    for (i, card) in ["virtio-net-pci", "e1000", "e1000e"].iter().enumerate() {
        let n = i + 2;
        let net = format!("user,id=n{i},net=10.0.{n}.0/24,ipv6-net=fd00:{n}::/64");
        q.args(["-netdev", &net]);
        q.args(["-device", &format!("{card},netdev=n{i},romfile=")]);
    }
    q.arg("-kernel").arg(elf);
    q
}

fn qemu(iso: &Path, uefi: bool, arch: Arch) -> Command {
    match arch {
        Arch::X86_64 => {
            let mut q = Command::new("qemu-system-x86_64");
            q.args([
                "-M",
                "q35",
                "-m",
                "256M",
                "-smp",
                "4",
                "-chardev",
                "stdio,id=console,signal=off",
                "-serial",
                "chardev:console",
                "-display",
                "none",
                "-no-reboot",
            ]);
            q.args(["-accel", "kvm", "-accel", "tcg"]);
            q.arg("-cdrom").arg(iso).args(["-boot", "order=d"]);
            for (i, name) in ["disk.img", "data.img"].iter().enumerate() {
                let disk = iso.with_file_name(name);
                q.arg("-drive").arg(format!(
                    "file={},if=none,format=raw,id=vd{i}",
                    disk.display()
                ));
                q.args(["-device", &format!("virtio-blk-pci,drive=vd{i}")]);
            }
            let disk = |name: &str, id: &str| {
                let file = iso.with_file_name(name);
                format!("file={},if=none,format=raw,id={id}", file.display())
            };
            q.args([
                "-device",
                "ahci,id=ahci0",
                "-drive",
                &disk("fat.img", "fatdisk"),
            ]);
            q.args(["-device", "ide-hd,drive=fatdisk,bus=ahci0.0"]);
            q.args([
                "-drive",
                &disk("ext4.img", "nvmedisk"),
                "-device",
                "nvme,serial=rustos,drive=nvmedisk",
            ]);
            for (i, card) in ["virtio-net-pci", "e1000", "e1000e"].iter().enumerate() {
                let n = i + 2;
                let net = format!("user,id=n{i},net=10.0.{n}.0/24,ipv6-net=fd00:{n}::/64");
                q.args(["-netdev", &net]);
                q.args(["-device", &format!("{card},netdev=n{i},romfile=")]);
            }
            if uefi {
                q.args(["-bios", OVMF]);
            }
            q
        }
        Arch::Aarch64 => {
            let mut q = Command::new("qemu-system-aarch64");
            q.args([
                "-M",
                "virt",
                "-smp",
                "4",
                "-m",
                "512M",
                "-nographic",
                "-serial",
                "mon:stdio",
                "-no-reboot",
            ]);
            if aarch64_kvm() {
                q.args(["-cpu", "host", "-accel", "kvm"]);
            } else {
                q.args(["-cpu", "cortex-a57", "-accel", "tcg"]);
            }
            let fw = if Path::new("/usr/share/AAVMF/AAVMF_CODE.fd").exists() {
                "/usr/share/AAVMF/AAVMF_CODE.fd"
            } else {
                "/usr/share/qemu-efi-aarch64/QEMU_EFI.fd"
            };
            q.args(["-bios", fw]);
            q.arg("-cdrom").arg(iso).args(["-boot", "d"]);
            q
        }
        Arch::Riscv64 => {
            let mut q = Command::new("qemu-system-riscv64");
            q.args([
                "-M",
                "virt,acpi=off",
                "-cpu",
                "rv64",
                "-m",
                "512M",
                "-nographic",
                "-serial",
                "mon:stdio",
                "-no-reboot",
            ]);
            q.args(["-accel", "tcg"]);
            if Path::new("/usr/share/qemu-efi-riscv64/RISCV_VIRT_CODE.fd").exists() {
                let code = "/usr/share/qemu-efi-riscv64/RISCV_VIRT_CODE.fd";
                let vars = iso.with_file_name("riscv64-vars.fd");
                let _ = fs::copy("/usr/share/qemu-efi-riscv64/RISCV_VIRT_VARS.fd", &vars);
                q.args([
                    "-drive",
                    &format!("if=pflash,format=raw,unit=0,file={code},readonly=on"),
                    "-drive",
                    &format!("if=pflash,format=raw,unit=1,file={}", vars.display()),
                ]);
            } else if Path::new("/usr/share/qemu-efi-riscv64/QEMU_EFI.fd").exists() {
                q.args(["-bios", "/usr/share/qemu-efi-riscv64/QEMU_EFI.fd"]);
            }
            q.arg("-drive")
                .arg(format!("file={},format=raw,if=none,id=cd0", iso.display()))
                .args(["-device", "virtio-blk-pci,drive=cd0"]);
            q
        }
    }
}

/// DNS_NAME with DNS_ADDR.
const HTTP_PORT: u16 = 18080;
const DNS_PORT: u16 = 15353;
const DNS_NAME: &str = "rustos.test";
const DNS_ADDR: [u8; 4] = [10, 9, 8, 7];

fn host_servers() -> Result {
    use std::net::{TcpListener, UdpSocket};
    // The guest reaches IPv4 loopback through 10.0.N.2 and IPv6 loopback through fd00:N::2.
    for host in ["127.0.0.1", "::1"] {
        let http = TcpListener::bind((host, HTTP_PORT))
            .map_err(|e| format!("HTTP server on {host} port {HTTP_PORT}: {e}"))?;
        thread::spawn(move || {
            for conn in http.incoming().flatten() {
                thread::spawn(move || {
                    let mut reader = BufReader::new(&conn);
                    let mut request = String::new();
                    let _ = reader.read_line(&mut request);
                    // The headers, up to the blank line.
                    let mut line = String::new();
                    while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
                        line.clear();
                    }
                    let reply = match request.split_whitespace().nth(1) {
                        Some("/busybox") => fs::read(BUSYBOX).ok(),
                        _ => None,
                    };
                    let mut conn = &conn;
                    let _ = match reply {
                        Some(body) => write!(
                            conn,
                            "HTTP/1.0 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        )
                        .and_then(|()| conn.write_all(&body)),
                        None => {
                            conn.write_all(b"HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                        }
                    };
                });
            }
        });
        let dns = UdpSocket::bind((host, DNS_PORT))
            .map_err(|e| format!("DNS server on {host} port {DNS_PORT}: {e}"))?;
        thread::spawn(move || {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = dns.recv_from(&mut buf) {
                if let Some(reply) = dns_reply(&buf[..n]) {
                    let _ = dns.send_to(&reply, from);
                }
            }
        });
    }
    Ok(())
}

/// Answers a one-question DNS query: DNS_NAME's A record, nothing else.
fn dns_reply(q: &[u8]) -> Option<Vec<u8>> {
    // Header (12 bytes), then the name as length-prefixed labels, then type and class.
    let mut at = 12;
    let mut labels = Vec::new();
    while *q.get(at)? != 0 {
        let len = q[at] as usize;
        labels.push(std::str::from_utf8(q.get(at + 1..at + 1 + len)?).ok()?);
        at += 1 + len;
    }
    let question = q.get(12..at + 5)?;
    let qtype = u16::from_be_bytes([q[at + 1], q[at + 2]]);
    let known = labels.join(".").eq_ignore_ascii_case(DNS_NAME);
    let answer = known && qtype == 1;
    let mut r = Vec::from(&q[..2]); // the query's id
    // Response, recursion desired and available; NXDOMAIN for unknown names.
    r.extend([
        0x81,
        if known { 0x80 } else { 0x83 },
        0,
        1,
        0,
        answer as u8,
        0,
        0,
        0,
        0,
    ]);
    r.extend(question);
    if answer {
        // Name (a pointer to the question's), type A, class IN, TTL 60, the address.
        r.extend([0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        r.extend(DNS_ADDR);
    }
    Some(r)
}

/// Boots the aarch64 ISO (or direct-boot ELF) and checks that the kernel and
/// aarch64 userland selftest pass.
fn boot_smoke_aarch64(image: &Path, direct: bool) -> Result {
    let start = Instant::now();
    let mut cmd = if direct {
        qemu_direct(image)
    } else {
        qemu(image, false, Arch::Aarch64)
    };
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(|l| l.ok()) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let mut ok = false;
    while let Ok(line) = rx.recv_timeout(BOOT_TIMEOUT.saturating_sub(start.elapsed())) {
        let line = strip_ansi(&line);
        if !line.trim().is_empty() {
            println!("  {}", line.trim());
        }
        if line.contains("aarch64: user ok") {
            ok = true;
            break;
        }
        if line.contains("user: FAIL")
            || line.contains("aarch64 sync exception")
            || line.contains("kernel panic")
        {
            while let Ok(rest) = rx.recv_timeout(Duration::from_millis(200)) {
                println!("  {}", strip_ansi(&rest).trim());
            }
            break;
        }
    }
    let mut off = false;
    while ok && !off && start.elapsed() < BOOT_TIMEOUT {
        off = child.try_wait()?.is_some();
        thread::sleep(Duration::from_millis(10));
    }
    let _ = child.kill();
    let _ = child.wait();
    if ok && off {
        println!("aarch64: boot ok in {:.0?}", start.elapsed());
        Ok(())
    } else if ok {
        Err("aarch64: QEMU still running after power down".into())
    } else {
        Err("aarch64: userland selftest did not pass".into())
    }
}

/// Boots the riscv64 ISO under UEFI and checks that the kernel reaches the end of init.
fn boot_smoke_riscv64(iso: &Path) -> Result {
    let start = Instant::now();
    let mut child = qemu(iso, false, Arch::Riscv64)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(|l| l.ok()) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let mut ok = false;
    let mut failed = false;
    while let Ok(line) = rx.recv_timeout(BOOT_TIMEOUT.saturating_sub(start.elapsed())) {
        let line = strip_ansi(&line);
        if !line.trim().is_empty() {
            println!("  {}", line.trim());
        }
        if line.contains("riscv64: kernel boot ok") || line.contains("kernel: init done") {
            ok = true;
            break;
        }
        if line.contains("kernel panic") || line.contains("!! riscv trap") {
            failed = true;
            while let Ok(rest) = rx.recv_timeout(Duration::from_millis(200)) {
                println!("  {}", strip_ansi(&rest).trim());
            }
            break;
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    if ok && !failed {
        println!("riscv64: boot ok");
        Ok(())
    } else {
        Err("riscv64: kernel did not reach init done".into())
    }
}

/// Boots the ISO under BIOS and UEFI; passes only if the kernel reaches BOOT_OK on both.
fn boot_test(iso: &Path) -> Result {
    for uefi in [false, true] {
        let fw = if uefi { "UEFI" } else { "BIOS" };
        fresh_disks(iso)?;
        let start = Instant::now();
        let mut child = qemu(iso, uefi, Arch::X86_64)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut stdin = child.stdin.take().unwrap();
        let mut script = CONSOLE_SCRIPT.iter().peekable();
        let stdout = child.stdout.take().unwrap();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(|l| l.ok()) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let mut user_start = None;
        let ok = loop {
            match rx.recv_timeout(BOOT_TIMEOUT.saturating_sub(start.elapsed())) {
                Ok(line) => {
                    let line = strip_ansi(&line);
                    if user_start.is_none() && line.contains(USER_STARTED) {
                        user_start = Some(start.elapsed());
                    }
                    if !line.trim().is_empty() {
                        println!("  {}", line.trim());
                    }
                    if line.contains(BOOT_OK) {
                        break true;
                    }
                    if let Some((_, input)) = script.next_if(|(trigger, _)| line.contains(trigger))
                    {
                        thread::sleep(Duration::from_millis(500));
                        stdin.write_all(input.as_bytes())?;
                        stdin.flush()?;
                    }
                    if line.contains("kernel panic") {
                        // Keep reading briefly so the panic message and frame get printed.
                        while let Ok(rest) = rx.recv_timeout(Duration::from_millis(200)) {
                            println!("  {}", strip_ansi(&rest).trim());
                        }
                        break false;
                    }
                }
                Err(_) => break false, // timed out, or QEMU exited (e.g. triple fault with -no-reboot)
            }
        };
        let elapsed = start.elapsed();
        // After BOOT_OK the machine must switch itself off (ACPI) and QEMU exit.
        let mut off = false;
        while ok && !off && start.elapsed() - elapsed < Duration::from_secs(5) {
            off = child.try_wait()?.is_some();
            thread::sleep(Duration::from_millis(10));
        }
        let _ = child.kill();
        let _ = child.wait();
        if !ok {
            return Err(format!("{fw}: kernel did not reach {BOOT_OK:?}").into());
        }
        if !off {
            return Err(format!("{fw}: QEMU still running after power down").into());
        }
        let user_start = user_start.ok_or(format!("{fw}: {USER_STARTED:?} never printed"))?;
        check_disks(iso.parent().unwrap()).map_err(|e| format!("{fw}: {e}"))?;
        println!(
            "{fw}: boot ok: /init started {user_start:.0?} after QEMU start, test done in {elapsed:.0?}"
        );
    }
    Ok(())
}

/// Drops ANSI escape sequences: OVMF clears the screen over serial.
fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            // Skip to the sequence's final letter, e.g. ESC[2J, ESC[01;01H.
            chars.by_ref().find(|c| c.is_ascii_alphabetic());
        } else {
            out.push(c);
        }
    }
    out
}
