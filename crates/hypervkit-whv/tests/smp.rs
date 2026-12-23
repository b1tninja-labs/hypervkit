#![allow(
    clippy::doc_markdown,
    clippy::too_many_lines,
    clippy::cast_possible_truncation
)]
//! How a second virtual processor is started under WHP with the local APIC emulation mode the monitor uses (xApic),
//! recorded on a real partition. Four attempts, one partition each, two virtual processors, 64 KiB of guest memory, no
//! device, no disk, no network. The write-up is `docs/smp-startup-2026-12-20.md`.
//!
//! `#[ignore]`: each test creates a hypervisor partition. The owner approved partition test runs on 2026-12-20.
//! Run on purpose: `cargo test -p hypervkit-whv --test smp -- --ignored --nocapture`, or through
//! `scripts\run-guest-tests.ps1 -IKnowThisStartsPartitions -Filter smp_`.
//!
//! Layout of the guest memory: the boot processor (VP 0) runs 32-bit flat protected-mode code at 0x1000 and writes the
//! memory-mapped xAPIC interrupt command register (0xFEE00300, destination in 0xFEE00310); the application processor
//! (VP 1) is expected to start in real mode at the SIPI vector 0x08, which is 0x8000, where it writes 0x42 and 0x43 to
//! port 0x80 and halts. The boot processor writes 0x55 to port 0x81 when its ICR writes are done.
//!
//! Every exit of both processors is printed with the time since the start of the attempt, and the register image of
//! VP 1 is printed at its first marker write.

use hypervkit_whv::{
    EXIT_HALT, EXIT_IO_PORT, GuestMemory, Partition, RegisterValue, Run, hypervisor_present, reg,
};
use hypervkit_whv::{InterruptControl, InterruptType};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const EXTENDED_VM_EXITS: u32 = 0x0000_0001;
const LOCAL_APIC_EMULATION_MODE: u32 = 0x0000_1005;
/// `WHvX64RegisterApicBase`, `WHvX64RegisterApicId`, `WHvRegisterInternalActivityState` (x64 value).
const APIC_BASE: u32 = 0x0000_2003;
const APIC_ID: u32 = 0x0000_3002;
const INTERNAL_ACTIVITY_STATE: u32 = 0x8000_0005;
/// `WHvRunVpExitReasonX64ApicInitSipiTrap`.
const EXIT_APIC_INIT_SIPI_TRAP: u32 = 0x0000_1006;
/// Extended exit bit 6, `X64ApicInitSipiExitTrap`.
const INIT_SIPI_TRAP_BIT: u64 = 1 << 6;
const BSP_AT: usize = 0x1000;
const AP_AT: usize = 0x8000;
const SIPI_VECTOR: u32 = 0x08;

/// `mov dword [abs32], imm32` in a 32-bit code segment.
fn mov_mem(code: &mut Vec<u8>, address: u32, value: u32) {
    code.extend_from_slice(&[0xC7, 0x05]);
    code.extend_from_slice(&address.to_le_bytes());
    code.extend_from_slice(&value.to_le_bytes());
}

/// BSP: INIT then SIPI to APIC id 1 through the xAPIC registers, a delay between them, a marker on port 0x81, `hlt`.
fn bsp_code() -> Vec<u8> {
    let mut c = Vec::new();
    mov_mem(&mut c, 0xFEE0_0310, 0x0100_0000); // ICR high: destination APIC id 1
    mov_mem(&mut c, 0xFEE0_0300, 0x0000_4500); // ICR low: INIT, level assert
    c.extend_from_slice(&[0xB9, 0x00, 0x10, 0x00, 0x00, 0x49, 0x75, 0xFD]); // mov ecx,0x1000; dec ecx; jnz -3
    mov_mem(&mut c, 0xFEE0_0310, 0x0100_0000);
    mov_mem(&mut c, 0xFEE0_0300, 0x0000_4600 | SIPI_VECTOR); // ICR low: SIPI, vector
    c.extend_from_slice(&[0xB0, 0x55, 0xE6, 0x81, 0xF4]); // mov al,0x55; out 0x81,al; hlt
    c
}

/// AP, real mode: `mov al,0x42; out 0x80,al; mov al,0x43; out 0x80,al; hlt`.
const AP_CODE: [u8; 9] = [0xB0, 0x42, 0xE6, 0x80, 0xB0, 0x43, 0xE6, 0x80, 0xF4];

struct Rig {
    partition: Partition,
    start: Instant,
}

/// One partition, two processors, xApic, optional extended-exit bits, 64 KiB at GPA 0 holding both programs.
fn rig(extended_exits: Option<u64>) -> (GuestMemory, Rig) {
    assert_eq!(hypervisor_present(), Ok(true));
    let mut memory = GuestMemory::new(0x1_0000).expect("host memory");
    assert!(memory.write(BSP_AT, &bsp_code()));
    assert!(memory.write(AP_AT, &AP_CODE));
    let partition = Partition::create().expect("create");
    partition.set_processor_count(2).expect("processor count");
    partition
        .set_property_raw(LOCAL_APIC_EMULATION_MODE, &1u32.to_le_bytes())
        .expect("xapic");
    if let Some(bits) = extended_exits {
        partition
            .set_property_raw(EXTENDED_VM_EXITS, &bits.to_le_bytes())
            .expect("extended exits");
    }
    partition.setup().expect("setup");
    partition.map_gpa(&mut memory, 0).expect("map gpa");
    for vp in 0..2 {
        partition.create_vp(vp).expect("create vp");
    }
    // The caller binds the memory first, so it is dropped after the partition that maps it.
    (
        memory,
        Rig {
            partition,
            start: Instant::now(),
        },
    )
}

impl Rig {
    fn say(&self, line: &str) {
        eprintln!("[{:>6} ms] {line}", self.start.elapsed().as_millis());
    }

    /// The BSP starts in 32-bit flat protected mode at BSP_AT.
    fn prepare_bsp(&self) {
        let code = RegisterValue::segment(0, 0xffff_ffff, 0x08, 0xC09B);
        let data = RegisterValue::segment(0, 0xffff_ffff, 0x10, 0xC093);
        self.partition
            .set_registers(
                0,
                &[
                    (reg::CR0, RegisterValue::from_u64(0x11)),
                    (reg::CS, code),
                    (reg::DS, data),
                    (reg::ES, data),
                    (reg::SS, data),
                    (reg::RFLAGS, RegisterValue::from_u64(2)),
                    (reg::RIP, RegisterValue::from_u64(BSP_AT as u64)),
                ],
            )
            .expect("bsp registers");
    }

    fn activity(&self, vp: u32) -> String {
        match self.partition.get_register_u64(vp, INTERNAL_ACTIVITY_STATE) {
            Ok(v) => format!("InternalActivityState(vp {vp}) = {v:#x}"),
            Err(e) => format!("InternalActivityState(vp {vp}) read failed: {e:?}"),
        }
    }

    /// Prints the register image of `vp` (verbatim bytes for segments and tables).
    fn image(&self, vp: u32) {
        let names: &[(&str, u32)] = &[
            ("RAX", reg::RAX),
            ("RIP", reg::RIP),
            ("RFLAGS", reg::RFLAGS),
            ("CS", reg::CS),
            ("DS", reg::DS),
            ("ES", reg::ES),
            ("SS", reg::SS),
            ("FS", reg::FS),
            ("GS", reg::GS),
            ("GDTR", reg::GDTR),
            ("IDTR", reg::IDTR),
            ("CR0", reg::CR0),
            ("CR3", reg::CR3),
            ("CR4", reg::CR4),
            ("EFER", reg::EFER),
            ("ApicBase", APIC_BASE),
            ("ApicId", APIC_ID),
            ("InternalActivityState", INTERNAL_ACTIVITY_STATE),
        ];
        for (name, code) in names {
            match self.partition.get_registers(vp, &[*code]) {
                Ok(v) => {
                    let b = v[0].0;
                    let hex = format!("{:032x}", u128::from_le_bytes(b));
                    self.say(&format!("vp {vp} {name} = {hex}"));
                }
                Err(e) => self.say(&format!("vp {vp} {name} read failed: {e:?}")),
            }
        }
    }
}

/// What the drivers share.
struct Shared {
    stop: AtomicBool,
    finished: AtomicUsize,
    marker: AtomicBool,
    trap_exits: AtomicUsize,
}

/// Runs `vp` until it halts, fails, is cancelled or something unexpected exits. Records every exit.
fn drive(rig: &Rig, shared: &Shared, vp: u32) {
    let mut count = 0u32;
    loop {
        if shared.stop.load(Ordering::Acquire) {
            break;
        }
        match rig.partition.run_once(vp) {
            Err(e) => {
                rig.say(&format!("vp {vp} run failed: {e:?}"));
                break;
            }
            Ok(Run::TimedOut(r)) => {
                rig.say(&format!("vp {vp} run returned canceled (reason {r:#x})"));
                break;
            }
            Ok(Run::Exited(x)) => {
                count += 1;
                rig.say(&format!(
                    "vp {vp} exit #{count}: reason {:#06x} rip {:#x} len {} port {:#x} rax {:#x} union0 {:#x}",
                    x.reason, x.rip, x.instruction_length, x.port, x.rax, x.union_words[0]
                ));
                match x.reason {
                    EXIT_IO_PORT => {
                        if vp == 1 && x.port == 0x80 && !shared.marker.swap(true, Ordering::AcqRel)
                        {
                            rig.say("vp 1 WROTE ITS MARKER");
                            rig.image(1);
                        }
                        let next = x.rip + u64::from(x.instruction_length);
                        if let Err(e) = rig
                            .partition
                            .set_registers(vp, &[(reg::RIP, RegisterValue::from_u64(next))])
                        {
                            rig.say(&format!("vp {vp} set rip failed: {e:?}"));
                            break;
                        }
                    }
                    EXIT_APIC_INIT_SIPI_TRAP => {
                        shared.trap_exits.fetch_add(1, Ordering::AcqRel);
                    }
                    EXIT_HALT => {
                        rig.say(&format!("vp {vp} halted"));
                        break;
                    }
                    _ => {
                        rig.say(&format!("vp {vp} unexpected exit, stopping it"));
                        break;
                    }
                }
            }
        }
    }
    shared.finished.fetch_add(1, Ordering::AcqRel);
}

/// Runs the listed processors on one thread each for at most `limit`, calls `act` from the calling thread every 10 ms
/// with the time elapsed since the run began, then cancels every run still in progress.
fn run(rig: &Rig, vps: &[u32], limit: Duration, mut act: impl FnMut(Duration, &Shared)) -> Shared {
    let shared = Shared {
        stop: AtomicBool::new(false),
        finished: AtomicUsize::new(0),
        marker: AtomicBool::new(false),
        trap_exits: AtomicUsize::new(0),
    };
    let canceller = rig.partition.canceller();
    let began = Instant::now();
    std::thread::scope(|scope| {
        for vp in vps {
            let (shared, vp) = (&shared, *vp);
            scope.spawn(move || drive(rig, shared, vp));
        }
        loop {
            std::thread::sleep(Duration::from_millis(10));
            let elapsed = began.elapsed();
            act(elapsed, &shared);
            let done = shared.finished.load(Ordering::Acquire) == vps.len();
            if done {
                break;
            }
            let over = elapsed >= limit;
            if over {
                shared.stop.store(true, Ordering::Release);
                for vp in vps {
                    canceller.cancel(*vp);
                }
            }
        }
    });
    shared
}

fn summary(rig: &Rig, shared: &Shared) {
    rig.say(&format!(
        "summary: vp1 marker seen = {}, init/sipi trap exits = {}",
        shared.marker.load(Ordering::Acquire),
        shared.trap_exits.load(Ordering::Acquire)
    ));
    rig.say(&rig.activity(0));
    rig.say(&rig.activity(1));
}

/// Attempt 1: nobody sends INIT or SIPI. VP 1 is given a real-mode register image by the host and run.
#[test]
#[ignore = "creates a hypervisor partition and two virtual processors on the host; run on purpose"]
fn smp_attempt_1_a_fresh_vp1_with_host_set_registers_and_no_start_event() {
    let (_memory, rig) = rig(None);
    rig.say(&rig.activity(0));
    rig.say(&rig.activity(1));
    rig.say("vp 1 image as created:");
    rig.image(1);
    let r = rig.partition.set_registers(
        1,
        &[
            (
                reg::CS,
                RegisterValue::segment(0x8000, 0xffff, 0x0800, 0x9b),
            ),
            (reg::RIP, RegisterValue::from_u64(0)),
            (reg::RFLAGS, RegisterValue::from_u64(2)),
        ],
    );
    rig.say(&format!("set CS:IP = 0800:0000 -> {r:?}"));
    rig.say(&rig.activity(1));
    rig.say("phase a: run vp 1 for 2 s with the host-set registers");
    let a = run(&rig, &[1], Duration::from_secs(2), |_, _| {});
    summary(&rig, &a);
    rig.say("phase b: write InternalActivityState = 0 on vp 1, then run it for 2 s");
    let w = rig
        .partition
        .set_registers(1, &[(INTERNAL_ACTIVITY_STATE, RegisterValue::from_u64(0))]);
    rig.say(&format!("set InternalActivityState = 0 -> {w:?}"));
    rig.say(&rig.activity(1));
    let b = run(&rig, &[1], Duration::from_secs(2), |_, _| {});
    summary(&rig, &b);
    rig.say(&format!(
        "RESULT attempt 1: phase a marker {}, phase b marker {}",
        a.marker.load(Ordering::Acquire),
        b.marker.load(Ordering::Acquire)
    ));
    // Observed 2026-12-20: a created VP 1 is suspended until started; clearing StartupSuspend starts it.
    assert!(!a.marker.load(Ordering::Acquire), "a fresh VP 1 ran");
    assert!(
        b.marker.load(Ordering::Acquire),
        "VP 1 did not run after StartupSuspend was cleared"
    );
}

/// Attempt 2: the BSP writes the xAPIC ICR (INIT, then SIPI vector 0x08) and no INIT/SIPI trap is requested.
#[test]
#[ignore = "creates a hypervisor partition and two virtual processors on the host; run on purpose"]
fn smp_attempt_2_the_bsp_writes_the_icr_and_the_platform_starts_vp1() {
    let (_memory, rig) = rig(None);
    rig.prepare_bsp();
    rig.say(&rig.activity(0));
    rig.say(&rig.activity(1));
    let s = run(&rig, &[0, 1], Duration::from_secs(3), |_, _| {});
    summary(&rig, &s);
    rig.say(&format!(
        "RESULT attempt 2: vp1 marker {}",
        s.marker.load(Ordering::Acquire)
    ));
    // Observed 2026-12-20: with no trap bit the platform starts VP 1 itself.
    assert!(
        s.marker.load(Ordering::Acquire),
        "VP 1 was not started by the BSP's ICR writes"
    );
    assert_eq!(s.trap_exits.load(Ordering::Acquire), 0);
}

/// Attempt 3: as attempt 2 with the INIT/SIPI trap requested (extended exit bit 6). The BSP's exits are resumed without
/// any action; if VP 1 has not started after 1.5 s the calling thread injects INIT and SIPI with `WHvRequestInterrupt`.
#[test]
#[ignore = "creates a hypervisor partition and two virtual processors on the host; run on purpose"]
fn smp_attempt_3_with_the_init_sipi_trap_requested() {
    let (_memory, rig) = rig(Some(INIT_SIPI_TRAP_BIT));
    rig.prepare_bsp();
    let mut injected = false;
    let s = run(&rig, &[0, 1], Duration::from_secs(4), |elapsed, shared| {
        if !injected
            && elapsed >= Duration::from_millis(1500)
            && !shared.marker.load(Ordering::Acquire)
        {
            injected = true;
            rig.say("vp 1 has not started: injecting INIT then SIPI through WHvRequestInterrupt");
            for (kind, vector) in [(InterruptType::Init, 0), (InterruptType::Sipi, SIPI_VECTOR)] {
                let mut control = InterruptControl::fixed(1, 0);
                control.interrupt_type = kind;
                control.vector = vector;
                rig.say(&format!(
                    "request_interrupt({kind:?}, dest 1, vector {vector:#x}) -> {:?}",
                    rig.partition.request_interrupt(control)
                ));
            }
        }
    });
    summary(&rig, &s);
    rig.say(&format!(
        "RESULT attempt 3: trap exits {}, injected {injected}, vp1 marker {}",
        s.trap_exits.load(Ordering::Acquire),
        s.marker.load(Ordering::Acquire)
    ));
    // Observed 2026-12-20: with the trap bit the BSP exits twice (INIT, SIPI), the platform does not start VP 1, and
    // the monitor's own INIT and SIPI do.
    assert_eq!(s.trap_exits.load(Ordering::Acquire), 2);
    assert!(
        injected,
        "the trap bit did not stop the platform from starting VP 1"
    );
    assert!(
        s.marker.load(Ordering::Acquire),
        "the injected INIT and SIPI did not start VP 1"
    );
}

/// Attempt 4: no guest ICR write at all (VP 0 is never run); after 300 ms the calling thread injects INIT and SIPI with
/// `WHvRequestInterrupt` (no trap bit). VP 1 is running (blocked) since the start.
#[test]
#[ignore = "creates a hypervisor partition and two virtual processors on the host; run on purpose"]
fn smp_attempt_4_the_monitor_injects_init_and_sipi() {
    let (_memory, rig) = rig(None);
    rig.say(&rig.activity(1));
    let mut injected = false;
    let s = run(&rig, &[1], Duration::from_secs(3), |elapsed, _| {
        if !injected && elapsed >= Duration::from_millis(300) {
            injected = true;
            for (kind, vector) in [(InterruptType::Init, 0), (InterruptType::Sipi, SIPI_VECTOR)] {
                let mut control = InterruptControl::fixed(1, 0);
                control.interrupt_type = kind;
                control.vector = vector;
                rig.say(&format!(
                    "request_interrupt({kind:?}, dest 1, vector {vector:#x}) -> {:?}",
                    rig.partition.request_interrupt(control)
                ));
            }
        }
    });
    summary(&rig, &s);
    rig.say(&format!(
        "RESULT attempt 4: vp1 marker {}",
        s.marker.load(Ordering::Acquire)
    ));
    // Observed 2026-12-20: the monitor's INIT then SIPI start a VP that was waiting for one, with no guest ICR write.
    assert!(
        s.marker.load(Ordering::Acquire),
        "the injected INIT and SIPI did not start VP 1"
    );
}
