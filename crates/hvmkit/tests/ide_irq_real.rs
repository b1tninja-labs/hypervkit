//! The built `hvworker` binary booting a hand-assembled Multiboot kernel that takes the IDE interrupt: the kernel programs the
//! 8259 pair (bases 0x20 and 0x28, only the cascade and IRQ 14 unmasked), installs IDT gates for vector 0x2E (and for the two
//! spurious vectors 0x27 and 0x2F), issues IDENTIFY and READ SECTORS (PIO) against a four-sector image the test writes under
//! the temp directory, waits with `sti; hlt` for IRQ 14, acknowledges by a status read in the handler, sends both EOIs, reads
//! the sector over port 0x1F0 with `rep insw` and prints every result on COM1. Before that it issues IDENTIFY with nIEN set
//! and counts no interrupt, and later masks the slave and counts none until the mask is lifted.
//!
//! `#[ignore]`: the test creates a hypervisor partition (owner approved 2026-12-20). Run with
//! `scripts\run-guest-tests.ps1 -IKnowThisStartsPartitions -Filter ide_irq`. 64 MiB, one processor, at most 20 s per guest; no
//! network, no existing VM, no image of anyone else's: the disk is the test's own file, opened read-only by the binary and
//! removed afterwards.

mod stub_asm;

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use stub_asm::{Asm, EXPECTED_EAX, field, flat_prologue, newline, show_mem, subroutines, wrap};

const BIN: &str = env!("CARGO_BIN_EXE_hvworker");
const BUF: u32 = 0x20_0000;
const IDENT: u32 = 0x20_0400;
/// Interrupt counter, then the status each handler run read (dword per interrupt), then the in-service registers read in the
/// last handler run and the spurious counter.
const CNT: u32 = 0x20_0800;
const STATUS: u32 = 0x20_0810;
const ISR_SLAVE: u32 = 0x20_0840;
const ISR_MASTER: u32 = 0x20_0844;
const SPUR: u32 = 0x20_0848;
const IDT_AT: u32 = 0x7_2000;
const SECTORS: usize = 4;

/// A scratch directory under the temp directory, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("hvworker-ideirq-{}-{tag}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create the scratch directory");
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A 4-sector image: sector `n` starts with `HVWORKER-SEC<n>`, the last two bytes of sector 0 are `55 AA`, the rest is a
/// counting pattern.
fn disk_image() -> Vec<u8> {
    let mut v = vec![0u8; 512 * SECTORS];
    for (i, b) in v.iter_mut().enumerate() {
        *b = u8::try_from(i % 251).unwrap();
    }
    for n in 0..SECTORS {
        let tag = format!("HVWORKER-SEC{n}");
        v[512 * n..512 * n + tag.len()].copy_from_slice(tag.as_bytes());
    }
    v[510] = 0x55;
    v[511] = 0xAA;
    v
}

struct Outcome {
    code: Option<i32>,
    stdout: String,
    stderr: String,
    seconds: f64,
}

fn run_cli(dir: &Scratch, args: &[&str]) -> Outcome {
    let out = dir.path("out.txt");
    let err = dir.path("err.txt");
    let started = Instant::now();
    let mut child = Command::new(BIN)
        .args(args)
        .stdin(Stdio::null())
        .stdout(std::fs::File::create(&out).unwrap())
        .stderr(std::fs::File::create(&err).unwrap())
        .spawn()
        .expect("start hvworker");
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait") {
            break Some(status);
        }
        if started.elapsed() > Duration::from_secs(90) {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let outcome = Outcome {
        code: status.and_then(|s| s.code()),
        stdout: std::fs::read_to_string(&out).unwrap_or_default(),
        stderr: std::fs::read_to_string(&err).unwrap_or_default(),
        seconds: started.elapsed().as_secs_f64(),
    };
    eprintln!("--- args: {args:?}");
    eprintln!(
        "--- exit code: {:?} after {:.1} s",
        outcome.code, outcome.seconds
    );
    eprintln!("--- stdout:\n{}", outcome.stdout);
    eprintln!("--- stderr:\n{}", outcome.stderr);
    outcome
}

/// `mov dx, port; mov al, value; out dx, al`.
fn out_dx(a: &mut Asm, port: u16, value: u8) {
    a.b(&[0x66, 0xBA]).b(&port.to_le_bytes());
    a.b(&[0xB0, value, 0xEE]);
}

/// `mov al, value; out port, al` (port below 0x100).
fn out8(a: &mut Asm, port: u8, value: u8) {
    a.b(&[0xB0, value, 0xE6, port]);
}

/// Task-file setup and the command write for one sector at `lba`, drive 0, LBA mode.
fn ata_setup(a: &mut Asm, command: u8, lba: u8) {
    out_dx(a, 0x1F6, 0xE0);
    out_dx(a, 0x1F2, 1);
    out_dx(a, 0x1F3, lba);
    out_dx(a, 0x1F4, 0);
    out_dx(a, 0x1F5, 0);
    out_dx(a, 0x1F7, command);
}

/// Reads the 256 words of the current block to `dest` with `rep insw`.
fn read_block(a: &mut Asm, dest: u32) {
    a.b(&[0xFC]); // cld
    a.mov_r(7, dest);
    a.mov_r(1, 256);
    a.b(&[0x66, 0xBA, 0xF0, 0x01]); // mov dx, 0x1f0
    a.b(&[0xF3, 0x66, 0x6D]); // rep insw
}

/// Polls the alternate status register (which does not acknowledge) until DRQ is set.
fn poll_drq_alt(a: &mut Asm, label: &'static str) {
    a.b(&[0x66, 0xBA, 0xF6, 0x03]); // mov dx, 0x3f6
    a.label(label);
    a.b(&[0xEC, 0xA8, 0x08]); // in al, dx; test al, 8
    a.j8(0x74, label); // jz
}

/// `cli`; loop `sti; hlt` until the interrupt counter reaches `target`; interrupts are left off. The `cli` before each check
/// and `sti; hlt` as an adjacent pair close the window in which an interrupt could arrive between the check and the `hlt`.
fn wait_irqs(a: &mut Asm, again: &'static str, done: &'static str, target: u8) {
    a.label(again);
    a.b(&[0xFA]); // cli
    a.load_eax(CNT);
    a.b(&[0x83, 0xF8, target]); // cmp eax, target
    a.j8(0x73, done); // jae
    a.b(&[0xFB, 0xF4]); // sti; hlt
    a.j8(0xEB, again);
    a.label(done);
}

/// Interrupts on, a busy loop of about 67 million iterations, interrupts off.
fn idle_with_interrupts(a: &mut Asm, label: &'static str) {
    a.b(&[0xFB]); // sti
    a.mov_r(1, 0x0400_0000);
    a.label(label);
    a.b(&[0x49]); // dec ecx
    a.j8(0x75, label); // jnz
    a.b(&[0xFA]); // cli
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

/// Prints `key`, the 16 bytes at `at` as text and the word at `at + 510`.
fn show_sector(
    a: &mut Asm,
    key: &'static str,
    label: &'static str,
    sig_key: &'static str,
    sig_label: &'static str,
    at: u32,
) {
    a.b(&[0xC6, 0x05]).dw(at + 16).b(&[0x00]); // mov byte [at+16], 0
    a.say(key, label);
    a.mov_r(6, at);
    a.call("print_str");
    newline(a);
    a.say(sig_key, sig_label); // before the load: print_str leaves AL = 0
    a.b(&[0x0F, 0xB7, 0x05]).dw(at + 510); // movzx eax, word [at+510]
    a.call("print_hex");
    newline(a);
}

/// The kernel. The handler for vector 0x2E reads the status register (the acknowledge), stores it, reads both in-service
/// registers, counts and sends both EOIs.
fn kernel() -> Vec<u8> {
    let mut a = Asm::new(stub_asm::base());
    a.b(&[0x3D]).dw(EXPECTED_EAX); // cmp eax, magic
    a.jcc32(0x85, "bad");
    flat_prologue(&mut a);
    a.say("IDE OK\n", "k_ok");
    for addr in [CNT, STATUS, STATUS + 4, STATUS + 8, STATUS + 12, SPUR] {
        a.mov_mem32(addr, 0);
    }
    set_gate(&mut a, 0x2E, "isr14");
    set_gate(&mut a, 0x27, "isr_spur");
    set_gate(&mut a, 0x2F, "isr_spur");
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
        (0x21, 0xFB), // the cascade only
        (0xA1, 0xBF), // IRQ 14 only
    ] {
        out8(&mut a, port, value);
    }

    // Phase A: nIEN set, IDENTIFY, interrupts on: nothing may arrive. Alternate status polls (no acknowledge).
    out_dx(&mut a, 0x3F6, 0x02);
    ata_setup(&mut a, 0xEC, 0);
    a.b(&[0xFB]); // sti
    poll_drq_alt(&mut a, "pollA");
    idle_with_interrupts(&mut a, "idleA");
    show_mem(&mut a, "a_irqs=", "k_a", CNT);
    read_block(&mut a, IDENT);
    show_mem(&mut a, "a_idw60=", "k_aid", IDENT + 120);

    // Phase B: nIEN clear, IDENTIFY, wait for the interrupt.
    out_dx(&mut a, 0x3F6, 0x00);
    ata_setup(&mut a, 0xEC, 0);
    wait_irqs(&mut a, "wB", "wBd", 1);
    show_mem(&mut a, "b_irqs=", "k_b", CNT);
    show_mem(&mut a, "b_stat=", "k_bs", STATUS);
    show_mem(&mut a, "b_isrs=", "k_bis", ISR_SLAVE);
    show_mem(&mut a, "b_isrm=", "k_bim", ISR_MASTER);
    read_block(&mut a, IDENT);
    show_mem(&mut a, "b_idw60=", "k_bid", IDENT + 120);

    // Phase C: READ SECTORS (PIO) of LBA 1.
    ata_setup(&mut a, 0x20, 1);
    wait_irqs(&mut a, "wC", "wCd", 2);
    show_mem(&mut a, "c_irqs=", "k_c", CNT);
    show_mem(&mut a, "c_stat=", "k_cs", STATUS + 4);
    read_block(&mut a, BUF);
    show_sector(&mut a, "c_sec=", "k_csec", "c_sig=", "k_csig", BUF);

    // Phase D: idle with interrupts on: no further interrupt, no spurious one.
    idle_with_interrupts(&mut a, "idleD");
    show_mem(&mut a, "d_irqs=", "k_d", CNT);
    show_mem(&mut a, "d_spur=", "k_dsp", SPUR);
    a.say("d_stat=", "k_dst");
    a.b(&[0x66, 0xBA, 0xF7, 0x01, 0xEC, 0x0F, 0xB6, 0xC0]); // mov dx, 0x1f7; in al, dx; movzx eax, al
    a.call("print_hex");
    newline(&mut a);

    // Phase E: slave masked, READ SECTORS of LBA 2: held; unmask: delivered.
    out8(&mut a, 0xA1, 0xFF);
    ata_setup(&mut a, 0x20, 2);
    idle_with_interrupts(&mut a, "idleE");
    show_mem(&mut a, "m_irqs=", "k_m", CNT);
    out8(&mut a, 0xA1, 0xBF);
    wait_irqs(&mut a, "wE", "wEd", 3);
    show_mem(&mut a, "u_irqs=", "k_u", CNT);
    show_mem(&mut a, "u_stat=", "k_us", STATUS + 8);
    read_block(&mut a, BUF);
    show_sector(&mut a, "u_sec=", "k_usec", "u_sig=", "k_usig", BUF);

    a.say("END\n", "k_end");
    a.call("power_off");
    a.label("bad");
    a.b(&[0x50]);
    a.say("MB BAD ", "k_bad");
    a.b(&[0x58]);
    a.call("print_hex");
    newline(&mut a);
    a.call("power_off");

    // The IRQ 14 handler.
    a.label("isr14");
    a.b(&[0x50, 0x53, 0x52]); // push eax, ebx, edx
    a.b(&[0x66, 0xBA, 0xF7, 0x01]); // mov dx, 0x1f7
    a.b(&[0xEC, 0x0F, 0xB6, 0xC0]); // in al, dx (the acknowledge); movzx eax, al
    a.b(&[0x8B, 0x1D]).dw(CNT); // mov ebx, [CNT]
    a.b(&[0x89, 0x04, 0x9D]).dw(STATUS); // mov [ebx*4 + STATUS], eax
    a.b(&[0xB0, 0x0B, 0xE6, 0xA0, 0xE4, 0xA0, 0x0F, 0xB6, 0xC0]); // OCW3 read ISR, slave
    a.store_eax(ISR_SLAVE);
    a.b(&[0xB0, 0x0B, 0xE6, 0x20, 0xE4, 0x20, 0x0F, 0xB6, 0xC0]); // master
    a.store_eax(ISR_MASTER);
    a.b(&[0x43]); // inc ebx
    a.b(&[0x89, 0x1D]).dw(CNT); // mov [CNT], ebx
    a.b(&[0xB0, 0x20, 0xE6, 0xA0, 0xE6, 0x20]); // EOI: slave, then master
    a.b(&[0x5A, 0x5B, 0x58, 0xCF]); // pop edx, ebx, eax; iretd
    // The spurious handler (nothing is expected here).
    a.label("isr_spur");
    a.b(&[0x50]);
    a.load_eax(SPUR);
    a.b(&[0x40]);
    a.store_eax(SPUR);
    a.b(&[0x58, 0xCF]);
    subroutines(&mut a);
    wrap(&a.finish())
}

fn write(dir: &Scratch, name: &str, bytes: &[u8]) -> String {
    let path = dir.path(name);
    std::fs::write(&path, bytes).unwrap();
    path.to_str().unwrap().to_owned()
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn ide_irq_14_reaches_a_guest_handler_through_the_8259_pair_and_honours_nien_and_the_mask() {
    let dir = Scratch::new("irq14");
    let kernel_path = write(&dir, "k.elf", &kernel());
    let image = write(&dir, "d.img", &disk_image());
    let out = run_cli(
        &dir,
        &[
            "run",
            "--multiboot-kernel",
            &kernel_path,
            "--legacy-irq",
            "--ide-disk",
            &image,
            "--mem-mib",
            "64",
            "--timeout-secs",
            "20",
            "--verbose",
        ],
    );
    let t = &out.stdout;
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert!(t.contains("IDE OK\n"), "{t:?}");
    assert_eq!(
        field(t, "a_irqs="),
        Some(0),
        "nIEN set: no interrupt: {t:?}"
    );
    assert_eq!(field(t, "a_idw60="), Some(4), "{t:?}");
    assert_eq!(field(t, "b_irqs="), Some(1), "{t:?}");
    let b_stat = field(t, "b_stat=").expect("status seen by the handler");
    assert_eq!(b_stat & 0x88, 0x08, "DRQ set and not busy: {b_stat:#x}");
    assert_eq!(
        field(t, "b_isrs="),
        Some(0x40),
        "IRQ 14 in service on the slave: {t:?}"
    );
    assert_eq!(
        field(t, "b_isrm="),
        Some(0x04),
        "the cascade in service on the master: {t:?}"
    );
    assert_eq!(field(t, "b_idw60="), Some(4), "{t:?}");
    assert_eq!(field(t, "c_irqs="), Some(2), "{t:?}");
    assert_eq!(field(t, "c_stat=").unwrap() & 0x88, 0x08, "{t:?}");
    assert!(t.contains("c_sec=HVWORKER-SEC1"), "{t:?}");
    assert_eq!(field(t, "c_sig="), Some(0x1312), "{t:?}");
    assert_eq!(field(t, "d_irqs="), Some(2), "no further interrupt: {t:?}");
    assert_eq!(field(t, "d_spur="), Some(0), "{t:?}");
    assert_eq!(field(t, "d_stat=").unwrap() & 0x89, 0, "idle: {t:?}");
    assert_eq!(
        field(t, "m_irqs="),
        Some(2),
        "the masked slave held it: {t:?}"
    );
    assert_eq!(field(t, "u_irqs="), Some(3), "delivered on unmask: {t:?}");
    assert_eq!(field(t, "u_stat=").unwrap() & 0x88, 0x08, "{t:?}");
    assert!(t.contains("u_sec=HVWORKER-SEC2"), "{t:?}");
    assert!(t.contains("END\n"), "{t:?}");
    assert!(t.contains("guest powered off"), "{t:?}");
    assert!(!out.stderr.contains("ended: deadline"), "{}", out.stderr);
    // 4 blocks of 256 words: IDENTIFY twice and READ SECTORS twice.
    assert!(out.stderr.contains("1f0: 1024"), "{}", out.stderr);
    assert!(
        out.stderr.contains("chipset legacy extint: injected 3 "),
        "three IDE vectors were injected (the only interrupts of this guest): {}",
        out.stderr
    );
}
