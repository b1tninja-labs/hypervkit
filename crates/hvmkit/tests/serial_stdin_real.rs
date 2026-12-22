//! The built `hvworker` binary with `--serial-stdin`, driven through a pipe: a hand-assembled Multiboot kernel programs the
//! 8259 (base 0x20, only IRQ 4 unmasked), turns the COM1 FIFO and receive interrupt on, prints `READY` and then, from the
//! IRQ 4 handler, reads every byte COM1 holds and writes it back. A `Q` ends it (it prints its counters and powers off). The
//! test writes into the child's stdin only after `READY`: enabling the FIFO clears what the receiver already held, as on a
//! real 16550.
//!
//! One more test boots the host's WSL2 Linux kernel (read in place, never copied or changed) with the built-in
//! `builtin-serial-echo` initramfs and types into its `ttyS0`; that guest has 256 MiB.
//!
//! `#[ignore]`: the test creates a hypervisor partition (owner approved 2026-12-20). Run with
//! `scripts\run-guest-tests.ps1 -IKnowThisStartsPartitions -Filter serial_stdin`. 64 MiB, one processor, at most 20 s per
//! guest; no network, no disk, no existing VM.

mod stub_asm;

use std::io::{Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use stub_asm::{Asm, EXPECTED_EAX, field, flat_prologue, newline, show_mem, subroutines, wrap};

const BIN: &str = env!("CARGO_BIN_EXE_hvworker");
const IRQS: u32 = 0x20_0000;
const BYTES: u32 = 0x20_0004;
const DONE: u32 = 0x20_0008;
const IDT_AT: u32 = 0x7_2000;

/// `mov dx, port; mov al, value; out dx, al`.
fn out_dx(a: &mut Asm, port: u16, value: u8) {
    a.b(&[0x66, 0xBA]).b(&port.to_le_bytes());
    a.b(&[0xB0, value, 0xEE]);
}

/// One interrupt gate (selector 0x10, present, 32-bit, DPL 0) for `vector` pointing at `handler`.
fn set_gate(a: &mut Asm, vector: u32, handler: &'static str) {
    let at = IDT_AT + 8 * vector;
    a.mov_mem32(at, 0x0010_0000);
    a.mov_mem32(at + 4, 0x0000_8E00);
    a.mov_r_label(0, handler);
    a.b(&[0x66, 0xA3]).dw(at); // mov [at], ax
    a.b(&[0xC1, 0xE8, 0x10]); // shr eax, 16
    a.b(&[0x66, 0xA3]).dw(at + 6);
}

fn kernel() -> Vec<u8> {
    let mut a = Asm::new(stub_asm::base());
    a.b(&[0x3D]).dw(EXPECTED_EAX); // cmp eax, magic
    a.jcc32(0x85, "bad");
    flat_prologue(&mut a);
    for addr in [IRQS, BYTES, DONE] {
        a.mov_mem32(addr, 0);
    }
    set_gate(&mut a, 0x24, "isr4");
    set_gate(&mut a, 0x27, "isr_spur");
    a.mov_mem32(IDT_AT + 0x200, 0x17F | ((IDT_AT & 0xFFFF) << 16));
    a.mov_mem32(IDT_AT + 0x204, IDT_AT >> 16);
    a.b(&[0x0F, 0x01, 0x1D]).dw(IDT_AT + 0x200); // lidt
    for (port, value) in [
        (0x20, 0x11),
        (0x21, 0x20),
        (0x21, 0x04),
        (0x21, 0x01),
        (0xA0, 0x11),
        (0xA1, 0x28),
        (0xA1, 0x02),
        (0xA1, 0x01),
        (0x21, 0xEF), // IRQ 4 only
        (0xA1, 0xFF),
    ] {
        out_dx(&mut a, port, value);
    }
    out_dx(&mut a, 0x3F9, 0x00); // IER off
    out_dx(&mut a, 0x3FA, 0x07); // FIFO on and cleared, trigger 1
    out_dx(&mut a, 0x3FC, 0x0B); // DTR, RTS, OUT2 (gates the interrupt line)
    out_dx(&mut a, 0x3F9, 0x01); // received data available
    a.say("READY\n", "k_ready");

    a.label("wait");
    a.b(&[0xFA]); // cli
    a.load_eax(DONE);
    a.b(&[0x83, 0xF8, 0x00]); // cmp eax, 0
    a.j8(0x75, "finish"); // jne
    a.b(&[0xFB, 0xF4]); // sti; hlt
    a.j8(0xEB, "wait");
    a.label("finish");
    newline(&mut a);
    show_mem(&mut a, "irqs=", "k_i", IRQS);
    show_mem(&mut a, "bytes=", "k_b", BYTES);
    a.say("END\n", "k_end");
    a.call("power_off");
    a.label("bad");
    a.say("MB BAD\n", "k_bad");
    a.call("power_off");

    a.label("isr4");
    a.b(&[0x50, 0x52]); // push eax, edx
    a.b(&[0xFF, 0x05]).dw(IRQS); // inc dword [IRQS]
    a.label("drain");
    a.b(&[0x66, 0xBA, 0xFD, 0x03, 0xEC, 0xA8, 0x01]); // mov dx, 0x3fd; in al, dx; test al, 1
    a.j8(0x74, "drained"); // jz
    a.b(&[0x66, 0xBA, 0xF8, 0x03, 0xEC]); // mov dx, 0x3f8; in al, dx
    a.call("putc"); // echo (AL)
    a.b(&[0xFF, 0x05]).dw(BYTES); // inc dword [BYTES]
    a.b(&[0x3C, b'Q']); // cmp al, 'Q'
    a.j8(0x75, "drain"); // jne
    a.b(&[0xC6, 0x05]).dw(DONE).b(&[0x01]); // mov byte [DONE], 1
    a.j8(0xEB, "drain");
    a.label("drained");
    a.b(&[0xB0, 0x20, 0x66, 0xBA, 0x20, 0x00, 0xEE]); // mov al, 0x20; mov dx, 0x20; out dx, al (EOI)
    a.b(&[0x5A, 0x58, 0xCF]); // pop edx, eax; iretd
    a.label("isr_spur");
    a.b(&[0xCF]);
    subroutines(&mut a);
    wrap(&a.finish())
}

/// A scratch directory under the temp directory, removed on drop.
struct Scratch(std::path::PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("hvworker-serialin-{}-{tag}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create the scratch directory");
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The running binary with its stdin held and its stdout collected as it arrives.
struct Guest {
    child: Child,
    stdin: Option<ChildStdin>,
    out: Arc<Mutex<Vec<u8>>>,
    reader: Option<std::thread::JoinHandle<()>>,
    err: std::path::PathBuf,
    started: Instant,
    _dir: Scratch,
}

impl Guest {
    fn start(tag: &str, seconds: u32) -> Self {
        let dir = Scratch::new(tag);
        let kernel_path = dir.0.join("k.elf");
        std::fs::write(&kernel_path, kernel()).unwrap();
        let seconds = seconds.to_string();
        let path = kernel_path.to_string_lossy().into_owned();
        let args = [
            "--multiboot-kernel",
            &path,
            "--legacy-irq",
            "--serial-stdin",
            "--mem-mib",
            "64",
            "--timeout-secs",
            &seconds,
            "--verbose",
        ];
        Self::spawn(dir, &args)
    }

    /// `hvworker run` with `args`, its stderr in `dir`.
    fn spawn(dir: Scratch, args: &[&str]) -> Self {
        let err = dir.0.join("err.txt");
        let mut child = Command::new(BIN)
            .arg("run")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(std::fs::File::create(&err).unwrap())
            .spawn()
            .expect("start hvworker");
        let stdin = child.stdin.take();
        let mut stdout = child.stdout.take().unwrap();
        let out = Arc::new(Mutex::new(Vec::new()));
        let sink = out.clone();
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
            out,
            reader: Some(reader),
            err,
            started: Instant::now(),
            _dir: dir,
        }
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.out.lock().unwrap()).into_owned()
    }

    fn wait_for(&self, needle: &str) {
        let until = Instant::now() + Duration::from_secs(30);
        while !self.text().contains(needle) {
            assert!(
                Instant::now() < until,
                "no {needle:?} within 30 s: {:?}",
                self.text()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn send(&mut self, bytes: &[u8]) {
        let stdin = self.stdin.as_mut().expect("stdin open");
        stdin.write_all(bytes).unwrap();
        stdin.flush().unwrap();
    }

    fn close_stdin(&mut self) {
        self.stdin = None;
    }

    /// Waits for the process to end and returns its exit code, stdout, stderr and the seconds it ran.
    fn finish(mut self) -> (Option<i32>, String, String, f64) {
        let status = loop {
            if let Some(status) = self.child.try_wait().expect("wait") {
                break Some(status);
            }
            if self.started.elapsed() > Duration::from_secs(90) {
                let _ = self.child.kill();
                let _ = self.child.wait();
                break None;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let seconds = self.started.elapsed().as_secs_f64();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        let out = self.text();
        let err = std::fs::read_to_string(&self.err).unwrap_or_default();
        let code = status.and_then(|s| s.code());
        let shown: String = out.chars().take(600).collect();
        eprintln!("--- exit code {code:?} after {seconds:.1} s");
        eprintln!("--- stdout ({} bytes):\n{shown}", out.len());
        eprintln!("--- stderr:\n{err}");
        (code, out, err, seconds)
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
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn serial_stdin_bytes_reach_an_irq_4_handler_and_come_back_past_the_fifo_depth() {
    let mut guest = Guest::start("echo", 20);
    guest.wait_for("READY\n");
    // 40 bytes, more than the 16 of the receive FIFO, one write.
    let first = b"hello from the host 0123456789ABCDEFGHIJ";
    guest.send(first);
    guest.wait_for("ABCDEFGHIJ");
    // Ctrl-] Ctrl-] sends one 0x1D (shown as '.' by the follow filter), then a carriage return and the end marker.
    guest.send(b"\x1d\x1d\r");
    guest.wait_for("ABCDEFGHIJ.\r");
    // More than the UART's 4096-byte queue: the producer holds back, so nothing is lost.
    let bulk = vec![b'a'; 6000];
    guest.send(&bulk);
    guest.send(b"Q");
    let (code, out, err, _) = guest.finish();
    assert_eq!(code, Some(0), "{err}");
    let echoed = format!(
        "READY\n{}.\r{}Q",
        std::str::from_utf8(first).unwrap(),
        "a".repeat(6000)
    );
    assert!(
        out.starts_with(&echoed),
        "the echo differs: {:?}",
        out.len()
    );
    assert_eq!(field(&out, "bytes="), Some(6000 + 40 + 2 + 1), "{err}");
    assert!(field(&out, "irqs=").unwrap() > 0);
    assert!(out.contains("END\n"));
    assert!(out.contains("guest powered off"));
    assert!(
        !err.contains("serial input:"),
        "nothing may be dropped: {err}"
    );
    assert!(err.contains("chipset legacy extint: injected"), "{err}");
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn serial_stdin_escape_then_dot_ends_the_run_while_the_guest_waits() {
    let mut guest = Guest::start("quit", 20);
    guest.wait_for("READY\n");
    guest.send(b"hi");
    guest.wait_for("hi");
    guest.send(b"\x1d.");
    let (code, out, err, seconds) = guest.finish();
    assert_eq!(code, Some(0), "{err}");
    assert!(err.contains("ended: stopped by the host"), "{err}");
    assert!(!out.contains("END\n"), "{out:?}");
    assert!(seconds < 15.0, "it took {seconds} s");
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn serial_stdin_end_of_file_stops_reading_and_leaves_the_guest_running() {
    let mut guest = Guest::start("eof", 6);
    guest.wait_for("READY\n");
    guest.send(b"xyz");
    guest.close_stdin();
    let (code, out, err, seconds) = guest.finish();
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("xyz"), "{out:?}");
    assert!(err.contains("ended: deadline"), "{err}");
    assert!(
        seconds >= 5.5,
        "the guest was not ended by the end of input: {seconds}"
    );
}

#[test]
#[ignore = "needs a partition and the host's WSL2 kernel: owner approved 2026-12-20"]
fn serial_stdin_lines_reach_a_linux_guest_through_ttys0() {
    let mut guest = Guest::spawn(
        Scratch::new("linux"),
        &[
            "--kernel",
            "wsl",
            "--initrd",
            "builtin-serial-echo",
            "--serial-stdin",
            "--mem-mib",
            "256",
            "--timeout-secs",
            "40",
            "--verbose",
        ],
    );
    // Written by the program once the port is open, so the driver's start-up can no longer clear what is typed.
    guest.wait_for("hvw-tty: ttyS0 open, waiting for a line");
    guest.send(b"hello from the host terminal\r");
    guest.wait_for("hvw-tty: got hello from the host terminal");
    // Past the 16-byte FIFO: a longer line, then one more.
    let long = "0123456789".repeat(12);
    guest.send(long.as_bytes());
    guest.send(b"\r");
    guest.wait_for(&format!("hvw-tty: got {long}"));
    guest.send(b"exit\r");
    let (code, out, err, _) = guest.finish();
    assert_eq!(code, Some(0), "{err}");
    // The tty's own echo, then the program's answer.
    assert!(
        out.contains("hello from the host terminal\r\nhvw-tty: got "),
        "no echo"
    );
    assert!(
        out.contains("IO-APIC") && out.contains("ttyS0"),
        "/proc/interrupts is missing"
    );
    assert!(
        out.contains("uart:16550A port:000003F8"),
        "/proc/tty/driver/serial is missing"
    );
    assert!(err.contains("ended: guest powered off"), "{err}");
    assert!(
        !err.contains("serial input:"),
        "nothing may be dropped: {err}"
    );
}
