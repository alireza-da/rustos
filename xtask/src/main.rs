//! Host build tool: `cargo xtask <build|run|test> [--release] [--uefi]`.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use std::{env, fs, thread};

const TARGET: &str = "x86_64-unknown-none";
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
const BOOT_TIMEOUT: Duration = Duration::from_secs(30);

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

fn main() {
    if let Err(e) = try_main() {
        eprintln!("xtask: {e}");
        std::process::exit(1);
    }
}

fn try_main() -> Result {
    let args: Vec<String> = env::args().skip(1).collect();
    let release = args.iter().any(|a| a == "--release");
    let uefi = args.iter().any(|a| a == "--uefi");
    match args.first().map(String::as_str) {
        Some("build") => build(release).map(drop),
        Some("run") => sh(&mut qemu(&build(release)?, uefi)),
        Some("test") => boot_test(&build(release)?),
        _ => Err("usage: cargo xtask <build|run|test> [--release] [--uefi]".into()),
    }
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

/// Builds the kernel and /init and packs them into a hybrid BIOS + UEFI bootable ISO.
fn build(release: bool) -> Result<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let target = root.join("target");

    let cargo_bin = env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let mut cargo = Command::new(&cargo_bin);
    cargo
        .current_dir(root)
        .args(["build", "-p", "kernel", "--target", TARGET]);
    if release {
        cargo.arg("--release");
    }
    sh(&mut cargo)?;
    let kernel = target
        .join(TARGET)
        .join(if release { "release" } else { "debug" })
        .join("kernel");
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
    let hello = fs::read(target.join(USER_TARGET).join("release/hello"))?;
    let glibc_hello = target.join(GLIBC_TARGET).join("release/hello");
    fs::write(
        iso_root.join("boot/initramfs.cpio"),
        initramfs(root, hello, &glibc_hello)?,
    )?;
    fs::copy(root.join("xtask/limine.conf"), boot.join("limine.conf"))?;
    for f in [
        "limine-bios.sys",
        "limine-bios-cd.bin",
        "limine-uefi-cd.bin",
    ] {
        fs::copy(limine.join(f), boot.join(f))?;
    }
    fs::copy(limine.join("BOOTX64.EFI"), efi.join("BOOTX64.EFI"))?;

    let iso = target.join("os-x86_64.iso");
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
    Ok(iso)
}

/// Root filesystem as a cpio "newc" archive, the format Linux initramfs uses:
/// /init, busybox with a symlink per applet in /bin, the hello test program (static, and
/// dynamic as hello-glibc), and the DYNAMIC programs, with the libraries `ldd` lists for the
/// dynamic ones at the same paths.
fn initramfs(root: &Path, hello: Vec<u8>, glibc_hello: &Path) -> Result<Vec<u8>> {
    let busybox = fs::read(BUSYBOX)
        .map_err(|e| format!("{BUSYBOX}: {e} (install the busybox-static package)"))?;
    let list = Command::new(BUSYBOX).arg("--list").output()?;
    let mut cpio = Cpio::default();
    cpio.add("bin", 0o040755, b"");
    cpio.add("dev", 0o040755, b"");
    cpio.add("proc", 0o040555, b"");
    cpio.add("sys", 0o040555, b"");
    cpio.add("tmp", 0o041777, b"");
    cpio.add("init", 0o100755, &fs::read(root.join("rootfs/init"))?);
    cpio.add("bin/busybox", 0o100755, &busybox);
    cpio.add("bin/hello", 0o100755, &hello);
    cpio.add("bin/hello-glibc", 0o100755, &fs::read(glibc_hello)?);
    for applet in String::from_utf8(list.stdout)?.lines() {
        if applet != "busybox" {
            cpio.add(&format!("bin/{applet}"), 0o120777, b"busybox");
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
        let mut dir = String::new();
        for part in path[1..]
            .split('/')
            .rev()
            .skip(1)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
        {
            dir = if dir.is_empty() {
                part.into()
            } else {
                format!("{dir}/{part}")
            };
            cpio.add(&dir, 0o040755, b"");
        }
        cpio.add(&path[1..], 0o100755, &fs::read(&path)?); // fs::read follows symlinks
    }
    Ok(cpio.finish())
}

/// cpio "newc" writer: entries and the inode number of the last one.
#[derive(Default)]
struct Cpio(Vec<u8>, u32);

impl Cpio {
    fn add(&mut self, name: &str, mode: u32, data: &[u8]) {
        self.1 += 1;
        // ino, mode, uid, gid, nlink, mtime, filesize, dev major/minor, rdev major/minor,
        // name size (with NUL), checksum.
        let size = data.len() as u32;
        let fields = [
            self.1,
            mode,
            0,
            0,
            1,
            0,
            size,
            0,
            0,
            0,
            0,
            name.len() as u32 + 1,
            0,
        ];
        self.0.extend_from_slice(b"070701");
        for f in fields {
            self.0.extend_from_slice(format!("{f:08x}").as_bytes());
        }
        self.0.extend_from_slice(name.as_bytes());
        self.0.push(0);
        self.pad();
        self.0.extend_from_slice(data);
        self.pad();
    }

    fn pad(&mut self) {
        self.0.resize(self.0.len().next_multiple_of(4), 0);
    }

    fn finish(mut self) -> Vec<u8> {
        self.add("TRAILER!!!", 0, b"");
        self.0
    }
}

fn qemu(iso: &Path, uefi: bool) -> Command {
    let mut q = Command::new("qemu-system-x86_64");
    q.args([
        "-M",
        "q35",
        "-m",
        "256M",
        "-smp",
        "4",
        // signal=off: ^C goes to the guest, not to QEMU.
        "-chardev",
        "stdio,id=console,signal=off",
        "-serial",
        "chardev:console",
        "-display",
        "none",
        "-no-reboot",
    ]);
    // KVM when /dev/kvm is usable, otherwise QEMU falls back to TCG emulation.
    q.args(["-accel", "kvm", "-accel", "tcg"]);
    q.arg("-cdrom").arg(iso);
    if uefi {
        q.args(["-bios", OVMF]);
    }
    q
}

/// Boots the ISO under BIOS and UEFI; passes only if the kernel reaches BOOT_OK on both.
fn boot_test(iso: &Path) -> Result {
    for uefi in [false, true] {
        let fw = if uefi { "UEFI" } else { "BIOS" };
        let start = Instant::now();
        let mut child = qemu(iso, uefi)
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
