//! `ROADMAP.md` row `hurd.boot.login`: the built `hypervkit` binary boots a preinstalled Debian GNU/Hurd image to
//! `login:` on COM1, logs in as `root` and runs one command (`docs/targets/legacy.md` 16.68 and 16.69 record the same by
//! hand). This test has never been run.
//!
//! `#[ignore]`: it creates a hypervisor partition, and needs the owner's word in chat first. It is outside the envelope of
//! the other partition tests (1024 MiB, a disk, `--timeout-secs 420`), so `scripts\run-guest-tests.ps1` does not list it.
//! One processor, no network outside the process: the NE2000 is on the in-process switch, where the `--net-peer` answers
//! the guest's DHCP. The hand runs had `--net-nat` there instead. The image is opened with `--ide-write ram` and is not
//! written; the test also compares its length and modification time.
//!
//! Neither the image nor the boot files are in the repository. They are untrusted data, read in place from:
//!
//! - `HVMKIT_HURD_IMAGE`: the raw disk image, with the root file system on its second partition;
//! - `HVMKIT_HURD_BOOT`: a directory with `gnumach-1.8-486-up` (unpacked), `ext2fs.static` and `exec.static`.
//!
//! Run, in a release build (the programmed I/O of a debug build is not expected to reach `login:` in time):
//! `cargo test --release -p hypervkit --test hurd_login_real -- --ignored --nocapture`.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

const BIN: &str = env!("CARGO_BIN_EXE_hypervkit");
const KERNEL: &str = "gnumach-1.8-486-up";
/// `--timeout-secs`: the guest is stopped by then, whatever the test is waiting for.
const GUEST_SECONDS: u64 = 420;
/// The process is killed after this long.
const PROCESS_LIMIT: Duration = Duration::from_secs(GUEST_SECONDS + 60);

/// The path named by the environment variable `name`.
fn env_path(name: &str) -> PathBuf {
    let value = std::env::var_os(name);
    PathBuf::from(value.unwrap_or_else(|| panic!("set {name} (nothing was started)")))
}

fn existing_file(path: PathBuf) -> String {
    assert!(
        path.is_file(),
        "no file {} (nothing was started)",
        path.display()
    );
    path.into_os_string()
        .into_string()
        .expect("a Unicode path (nothing was started)")
}

/// Length and modification time.
fn stamp(path: &Path) -> (u64, SystemTime) {
    let meta = std::fs::metadata(path).expect("stat the image");
    (meta.len(), meta.modified().expect("modification time"))
}

/// A file for the child's stderr under the temp directory, removed on drop.
struct ErrFile(PathBuf);

impl Drop for ErrFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// The running binary with its stdin held and its stdout (the serial port) collected as it arrives.
struct Guest {
    child: Child,
    stdin: ChildStdin,
    serial: Arc<Mutex<Vec<u8>>>,
    reader: Option<std::thread::JoinHandle<()>>,
    err: ErrFile,
    started: Instant,
}

impl Guest {
    /// `hypervkit run` with `args`.
    fn spawn(args: &[&str]) -> Self {
        let err = ErrFile(
            std::env::temp_dir().join(format!("hypervkit-hurdlogin-{}.txt", std::process::id())),
        );
        let stderr = std::fs::File::create(&err.0).expect("create the stderr file");
        let mut child = Command::new(BIN)
            .arg("run")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(stderr)
            .spawn()
            .expect("start hypervkit");
        let stdin = child.stdin.take().expect("piped stdin");
        let mut stdout = child.stdout.take().expect("piped stdout");
        let serial = Arc::new(Mutex::new(Vec::new()));
        let sink = serial.clone();
        let reader = std::thread::spawn(move || {
            let mut buffer = [0u8; 4096];
            while let Ok(n) = stdout.read(&mut buffer) {
                if n == 0 {
                    break;
                }
                sink.lock().unwrap().extend_from_slice(&buffer[..n]);
            }
        });
        Self {
            child,
            stdin,
            serial,
            reader: Some(reader),
            err,
            started: Instant::now(),
        }
    }

    fn text_from(&self, from: usize) -> String {
        String::from_utf8_lossy(&self.serial.lock().unwrap()[from..]).into_owned()
    }

    fn stderr(&self) -> String {
        std::fs::read_to_string(&self.err.0).unwrap_or_default()
    }

    /// Waits until the serial text past byte `from` contains `needle`.
    fn wait_for(&mut self, from: usize, needle: &str, seconds: u64) {
        let until = Instant::now() + Duration::from_secs(seconds);
        loop {
            // Asked before the text is read, so that the last output of an ended process is still looked at.
            let ended = self
                .reader
                .as_ref()
                .is_none_or(std::thread::JoinHandle::is_finished);
            if self.text_from(from).contains(needle) {
                return;
            }
            assert!(
                !ended && Instant::now() < until,
                "no {needle:?} after {:.0} s (the guest {})\n--- serial:\n{}\n--- stderr:\n{}",
                self.started.elapsed().as_secs_f64(),
                if ended { "ended" } else { "is running" },
                self.text_from(0),
                self.stderr()
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// Writes `bytes` to the guest's COM1 and returns where the answer to them begins.
    fn send(&mut self, bytes: &[u8]) -> usize {
        let from = self.serial.lock().unwrap().len();
        self.stdin.write_all(bytes).expect("write to the guest");
        self.stdin.flush().expect("flush");
        from
    }

    /// Waits for the process to end and returns its exit code, serial text and stderr.
    fn finish(mut self) -> (Option<i32>, String, String) {
        let status = loop {
            if let Some(status) = self.child.try_wait().expect("wait") {
                break Some(status);
            }
            if self.started.elapsed() > PROCESS_LIMIT {
                let _ = self.child.kill();
                let _ = self.child.wait();
                break None;
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        let code = status.and_then(|s| s.code());
        let out = self.text_from(0);
        let err = self.stderr();
        eprintln!(
            "--- exit code {code:?} after {:.1} s",
            self.started.elapsed().as_secs_f64()
        );
        eprintln!("--- serial:\n{out}");
        eprintln!("--- stderr:\n{err}");
        (code, out, err)
    }
}

impl Drop for Guest {
    fn drop(&mut self) {
        // A failed assertion must not leave the process (and its partition) behind.
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[test]
#[ignore = "needs a partition: the owner's word first; boots a Hurd image named by HVMKIT_HURD_IMAGE, up to 7 minutes"]
fn hurd_preinstalled_image_reaches_login_and_runs_a_command_as_root() {
    assert!(
        std::hint::black_box(!cfg!(debug_assertions)),
        "use a release build: cargo test --release (nothing was started)"
    );
    let boot = env_path("HVMKIT_HURD_BOOT");
    let image = existing_file(env_path("HVMKIT_HURD_IMAGE"));
    let kernel = existing_file(boot.join(KERNEL));
    // The module strings of `docs/targets/legacy.md` 16.11; `${...}` is expanded by the boot loader, not here.
    let ext2fs = format!(
        "{}=ext2fs --multiboot-command-line=${{kernel-command-line}} --host-priv-port=${{host-port}} \
         --device-master-port=${{device-port}} --exec-server-task=${{exec-task}} -T typed ${{root}} $(task-create) \
         $(task-resume)",
        existing_file(boot.join("ext2fs.static"))
    );
    let exec = format!(
        "{}=exec $(exec-task=task-create)",
        existing_file(boot.join("exec.static"))
    );
    let before = stamp(Path::new(&image));
    let seconds = GUEST_SECONDS.to_string();

    let mut guest = Guest::spawn(&[
        "--multiboot-kernel",
        &kernel,
        "--multiboot-cmdline",
        "root=device:hd0s2 console=com0",
        "--multiboot-module",
        &ext2fs,
        "--multiboot-module",
        &exec,
        "--cpus",
        "1",
        "--mem-mib",
        "1024",
        "--timeout-secs",
        &seconds,
        "--legacy-irq",
        "--multiboot-smp-tables",
        "--ide-disk",
        &image,
        "--ide-write",
        "ram",
        "--ide-compat",
        "legacy",
        "--legacy-nic",
        "ne2000",
        "--net-switch",
        "--net-peer",
        "10.0.2.2",
        "--serial-stdin",
        "--verbose",
    ]);
    guest.wait_for(0, "login: ", 330);
    let from = guest.send(b"root\r");
    guest.wait_for(from, ":~# ", 60);
    // The echo of the typed line holds neither `GNU` at the end of a line nor `DONE:`.
    let from = guest.send(b"uname -s; echo DO''NE:$?\r");
    guest.wait_for(from, "GNU\r\nDONE:0", 60);
    // Ctrl-] then `.` ends the run from the host side.
    guest.send(b"\x1d.");
    let (code, out, err) = guest.finish();

    assert_eq!(code, Some(0), "{err}");
    assert!(err.contains("ended: stopped by the host"), "{err}");
    assert!(out.contains("login:"), "{out}");
    assert!(err.contains(", 0 writes refused at the cap"), "{err}");
    assert_eq!(stamp(Path::new(&image)), before, "the image was written");
}
