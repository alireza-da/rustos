//! Host build tool: `cargo xtask <build|run|test> [--release] [--uefi]`.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use std::{env, fs, thread};

const TARGET: &str = "x86_64-unknown-none";
/// Target for user programs: ordinary static Linux binaries.
const USER_TARGET: &str = "x86_64-unknown-linux-musl";
const LIMINE_TAG: &str = "v11.4.1-binary";
const LIMINE_REPO: &str = "https://github.com/limine-bootloader/limine.git";
const OVMF: &str = "/usr/share/ovmf/OVMF.fd";
/// Printed by the kernel when /init (the hello program) exits cleanly.
const BOOT_OK: &str = "user: pid 1 exited with status 0";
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
    fs::copy(
        target.join(USER_TARGET).join("release/hello"),
        iso_root.join("boot/init"),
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

fn qemu(iso: &Path, uefi: bool) -> Command {
    let mut q = Command::new("qemu-system-x86_64");
    q.args([
        "-M",
        "q35",
        "-m",
        "256M",
        "-serial",
        "stdio",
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
        let mut child = qemu(iso, uefi).stdout(Stdio::piped()).spawn()?;
        let stdout = child.stdout.take().unwrap();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(|l| l.ok()) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let ok = loop {
            match rx.recv_timeout(BOOT_TIMEOUT.saturating_sub(start.elapsed())) {
                Ok(line) => {
                    let line = strip_ansi(&line);
                    if !line.trim().is_empty() {
                        println!("  {}", line.trim());
                    }
                    if line.contains(BOOT_OK) {
                        break true;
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
        let _ = child.kill();
        let _ = child.wait();
        if !ok {
            return Err(format!("{fw}: kernel did not reach {BOOT_OK:?}").into());
        }
        println!("{fw}: boot ok in {elapsed:.0?} (QEMU start to /init exit)");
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
