//! The memory-access arm of [`Monitor::handle_exit`], driven with fake exit contexts and a scripted register file: no
//! partition is created. The 64-bit table uses the old decoder, [`hypervkit_whv::mmio::decode`], as the oracle.

use super::super::{Ending, Hypervisor, Monitor, Step};
use crate::chipset_host::{ChipsetHost, HPET_BASE, IOAPIC_BASE};
use crate::clock::ManualClock;
use hypervkit_whv::mmio::{self, MmioKind};
use hypervkit_whv::mmio_decode::{CodeMode, MmioInsn, Refusal};
use hypervkit_whv::{
    EXIT_MEMORY_ACCESS, ExitContext, GuestMemory, HResult, RegisterValue, Run, reg,
};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const ATTR_LONG: u64 = 1 << 13;
const ATTR_DEFAULT: u64 = 1 << 14;

/// One `set_registers` call: (register name, low 64 bits) pairs.
type Write = Vec<(u32, u64)>;

/// A hypervisor with a fixed general-purpose register file that records the register writes.
struct Hv {
    regs: [u64; 16],
    writes: Mutex<Vec<Write>>,
}

impl Hv {
    fn new() -> Self {
        let mut regs = [0u64; 16];
        for (i, value) in regs.iter_mut().enumerate() {
            *value = 0x1111_0000_2222_0000u64.wrapping_mul(i as u64 + 1) | (0x80 + i as u64);
        }
        regs[0] = 0xffff_ffff_8765_4321;
        regs[1] = 0x0000_0000_0000_0001;
        Self {
            regs,
            writes: Mutex::new(Vec::new()),
        }
    }

    fn writes(&self) -> Vec<Write> {
        self.writes.lock().unwrap().clone()
    }
}

impl Hypervisor for Hv {
    fn run_once(&self, _vp: u32) -> Result<Run, HResult> {
        Err(HResult(-1))
    }
    fn cancel(&self, _vp: u32) {}
    fn set_registers(&self, _vp: u32, registers: &[(u32, RegisterValue)]) -> Result<(), HResult> {
        self.writes
            .lock()
            .unwrap()
            .push(registers.iter().map(|r| (r.0, r.1.as_u64())).collect());
        Ok(())
    }
    fn post_synic_message(&self, _vp: u32, _sint: u32, _message: &[u8]) -> Result<(), HResult> {
        Ok(())
    }
    fn signal_synic_event(&self, _vp: u32, _sint: u8, _flag: u16) -> Result<bool, HResult> {
        Ok(true)
    }
    fn get_registers(&self, _vp: u32, names: &[u32]) -> Result<Vec<RegisterValue>, HResult> {
        Ok(names
            .iter()
            .map(|&n| RegisterValue::from_u64(self.regs[n as usize & 15]))
            .collect())
    }
}

fn monitor() -> Monitor {
    let clock = Arc::new(ManualClock::new());
    let memory = GuestMemory::new(1 << 20).expect("guest memory");
    let mut m = Monitor::new(memory, clock.clone(), 1);
    m.chipset = Some(Box::new(ChipsetHost::new(clock, 1_800_000_000)));
    m
}

/// A memory-access exit (`WHV_RUN_VP_EXIT_CONTEXT`) with the given code size, `Rip`, instruction bytes, access type
/// (`write`) and guest-physical address.
fn exit(mode: CodeMode, rip: u64, bytes: &[u8], write: bool, gpa: u64) -> ExitContext {
    exit_with_count(
        mode,
        rip,
        bytes,
        u8::try_from(bytes.len()).unwrap(),
        write,
        gpa,
    )
}

fn exit_with_count(
    mode: CodeMode,
    rip: u64,
    bytes: &[u8],
    count: u8,
    write: bool,
    gpa: u64,
) -> ExitContext {
    let (attributes, state) = match mode {
        CodeMode::Bits64 => (ATTR_LONG, 0x14u64),
        CodeMode::Bits32 => (ATTR_DEFAULT, 0x04),
        CodeMode::Bits16 => (0, 0),
    };
    let mut raw = [0u8; 224];
    let mut put = |at: usize, value: u64, len: usize| {
        raw[at..at + len].copy_from_slice(&value.to_le_bytes()[..len]);
    };
    put(0, u64::from(EXIT_MEMORY_ACCESS), 4);
    put(8, state, 2);
    put(16, 0, 8); // Cs.Base
    put(24, 0xffff_ffff | (8 << 32) | (attributes << 48), 8); // limit, selector, attributes
    put(32, rip, 8);
    put(48, u64::from(count), 1);
    put(68, u64::from(write), 4); // AccessInfo.AccessType; GpaUnmapped is not needed
    put(72, gpa, 8);
    raw[52..52 + bytes.len()].copy_from_slice(bytes);
    ExitContext::from_bytes(&raw)
}

fn ended(step: &Step) -> &str {
    match step {
        Step::End(Ending::Unhandled(text)) => text,
        other => panic!("expected the run to end Unhandled, got {other:?}"),
    }
}

/// The chipset's whole report and the refusal counters: what a refused access must leave unchanged.
fn device_state(m: &Monitor) -> String {
    format!("{:?}", m.chipset.as_ref().unwrap().host().report())
}

fn selecting_version(m: &mut Monitor) {
    assert!(m.mmio_store(IOAPIC_BASE, 4, 1));
}

// ---- 64-bit regression -------------------------------------------------------------------------------------------

/// Long64 rows: (bytes, write, gpa).
fn long64_table() -> Vec<(Vec<u8>, bool, u64)> {
    let version = IOAPIC_BASE + 0x10;
    vec![
        (vec![0x8b, 0x00], false, version),             // mov eax, [rax]
        (vec![0x48, 0x8b, 0x08], false, HPET_BASE),     // mov rcx, [rax]
        (vec![0x0f, 0xb6, 0x10], false, HPET_BASE + 4), // movzx edx, byte [rax]
        (vec![0x0f, 0xb7, 0x18], false, HPET_BASE + 4), // movzx ebx, word [rax]
        (vec![0x66, 0x8b, 0x00], false, version),       // mov ax, [rax]
        (vec![0x44, 0x8b, 0x00], false, version),       // mov r8d, [rax]
        (vec![0x8a, 0x00], false, version),             // mov al, [rax]
        (vec![0x40, 0x8a, 0x30], false, version),       // mov sil, [rax]
        (vec![0x8b, 0x05, 0, 0, 0, 0], false, version), // mov eax, [rip+0]
        (vec![0x65, 0x8b, 0x00], false, version),       // mov eax, gs:[rax]
        (vec![0x48, 0x0f, 0xb7, 0x08], false, HPET_BASE + 4), // movzx rcx, word [rax]
        (vec![0x89, 0x08], true, IOAPIC_BASE),          // mov [rax], ecx
        (vec![0x88, 0x08], true, IOAPIC_BASE),          // mov [rax], cl
        (vec![0x66, 0x89, 0x08], true, IOAPIC_BASE),    // mov [rax], cx
        (vec![0x48, 0x89, 0x08], true, HPET_BASE + 0x10), // mov [rax], rcx
        (vec![0x41, 0x89, 0x10], true, IOAPIC_BASE),    // mov [r8], edx
        (vec![0xc7, 0x00, 1, 0, 0, 0], true, IOAPIC_BASE), // mov dword [rax], 1
        (vec![0xc6, 0x00, 1], true, IOAPIC_BASE),       // mov byte [rax], 1
        (
            vec![0x48, 0xc7, 0x00, 0xfe, 0xff, 0xff, 0xff],
            true,
            HPET_BASE + 0x10,
        ), // mov qword [rax], -2 (sign-extended)
        (vec![0x66, 0xc7, 0x00, 0x34, 0x12], true, IOAPIC_BASE), // mov word [rax], 0x1234
        (vec![0x8b, 0x04, 0x25, 0x10, 0, 0xc0, 0xfe], false, version), // mov eax, [0xfec00010]
        (vec![0x89, 0x44, 0x24, 0x08], true, IOAPIC_BASE), // mov [rsp+8], eax
    ]
}

#[test]
fn a_64_bit_access_does_what_the_old_decoder_did_byte_for_byte() {
    let hv = Hv::new();
    let mut served = 0;
    for (bytes, write, gpa) in long64_table() {
        let rip = 0x7fff_0000_1000;
        let mut a = monitor();
        let mut b = monitor();
        selecting_version(&mut a);
        selecting_version(&mut b);
        // The oracle: the old decoder, then the device calls it made, on a twin monitor.
        let op = mmio::decode(&bytes, &hv.regs)
            .expect("the table holds only what the old decoder served");
        let next = rip + u64::from(op.length);
        let expected: Write = match op.kind {
            MmioKind::Read { dest_reg, size, .. } => {
                let loaded = b.mmio_load(gpa, usize::from(size)).unwrap();
                let new = op
                    .kind
                    .apply_read(hv.regs[usize::from(dest_reg & 15)], loaded);
                vec![(u32::from(dest_reg & 15), new), (reg::RIP, next)]
            }
            MmioKind::Write { value, size } => {
                assert!(b.mmio_store(gpa, usize::from(size), value));
                vec![(reg::RIP, next)]
            }
        };
        hv.writes.lock().unwrap().clear();
        let step = a.handle_exit(&hv, 0, &exit(CodeMode::Bits64, rip, &bytes, write, gpa));
        assert_eq!(step, Step::Continue, "{bytes:02x?}");
        assert_eq!(hv.writes(), vec![expected], "{bytes:02x?}");
        assert_eq!(device_state(&a), device_state(&b), "{bytes:02x?}");
        assert!(a.mmio_refusals.is_empty());
        served += 1;
    }
    assert_eq!(served, long64_table().len());
}

#[test]
fn the_old_decoder_serves_nothing_the_bridge_refuses() {
    // A bounded version of the differential that justifies having no fallback (module documentation of `mmio_bridge`):
    // every first byte, a spread of second bytes, ModRM bytes and prefixes, then a seeded random sample.
    let regs = Hv::new().regs;
    let tail = [
        0x25u8, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x01, 0x02, 0x03, 0x04,
    ];
    let mut checked = 0u32;
    let mut compare = |bytes: &[u8]| {
        let (Ok(old), Ok(new)) = (
            mmio::decode(bytes, &regs),
            MmioInsn::decode(bytes, CodeMode::Bits64),
        ) else {
            // Old serves, new refuses: only allowed past 15 bytes.
            if mmio::decode(bytes, &regs).is_ok() {
                assert!(
                    matches!(
                        MmioInsn::decode(bytes, CodeMode::Bits64),
                        Err(Refusal::TooLong)
                    ) && bytes.len() > 15,
                    "old decoder serves {bytes:02x?}, new refuses it"
                );
            }
            return;
        };
        assert_eq!(old.length, new.len, "{bytes:02x?}");
        checked += 1;
    };
    for a in 0..=255u8 {
        for b in (0..=255u8).step_by(3) {
            for c in [0x00u8, 0x05, 0x04, 0x45, 0x84, 0x25, 0xc0] {
                let mut v = vec![a, b, c];
                v.extend_from_slice(&tail);
                for len in 1..=v.len() {
                    compare(&v[..len]);
                }
            }
        }
    }
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let interesting = [
        0x66u8, 0x67, 0x2e, 0x65, 0x48, 0x44, 0x40, 0xf0, 0xf3, 0x0f, 0x89, 0x8b, 0x88, 0x8a, 0xc7,
        0xc6, 0xb6, 0xb7, 0xbe, 0xbf, 0x63, 0xa0, 0xa3,
    ];
    for _ in 0..20_000 {
        let len = usize::try_from(next() % 16).unwrap() + 1;
        let v: Vec<u8> = (0..len)
            .map(|_| {
                let x = next();
                if x % 3 == 0 {
                    interesting[usize::try_from(x >> 8).unwrap() % interesting.len()]
                } else {
                    u8::try_from((x >> 16) & 0xff).unwrap()
                }
            })
            .collect();
        compare(&v);
    }
    assert!(
        checked > 1000,
        "the sweep must reach instructions both decoders serve: {checked}"
    );
    // The one divergence: fourteen prefixes and `mov eax, [rax]` are sixteen bytes, which no processor executes.
    let mut long = vec![0x66u8; 14];
    long.extend_from_slice(&[0x8b, 0x00]);
    assert!(mmio::decode(&long, &regs).is_ok());
    assert_eq!(
        MmioInsn::decode(&long, CodeMode::Bits64).unwrap_err(),
        Refusal::TooLong
    );
}

// ---- 32- and 16-bit guests -----------------------------------------------------------------------------------------

#[test]
fn a_32_bit_guest_uses_the_moffs_forms_and_the_address_size_prefix() {
    let hv = Hv::new();
    // a1 moffs32: mov eax, [0xfec00010]; the version register after selecting it.
    let mut m = monitor();
    selecting_version(&mut m);
    let step = m.handle_exit(
        &hv,
        0,
        &exit(
            CodeMode::Bits32,
            0x1000,
            &[0xa1, 0x10, 0x00, 0xc0, 0xfe],
            false,
            IOAPIC_BASE + 0x10,
        ),
    );
    assert_eq!(step, Step::Continue);
    assert_eq!(
        hv.writes(),
        vec![vec![(0, 0x0017_0020), (reg::RIP, 0x1005)]],
        "eax is loaded and the upper half cleared"
    );
    // a0: mov al, [moffs32] merges into the old rax (the I/O APIC answers a one-byte read with all ones).
    hv.writes.lock().unwrap().clear();
    m.handle_exit(
        &hv,
        0,
        &exit(
            CodeMode::Bits32,
            0x2000,
            &[0xa0, 0x10, 0x00, 0xc0, 0xfe],
            false,
            IOAPIC_BASE + 0x10,
        ),
    );
    assert_eq!(
        hv.writes(),
        vec![vec![(0, 0xffff_ffff_8765_43ff), (reg::RIP, 0x2005)]]
    );
    // a3: mov [moffs32], eax stores eax to the select register.
    hv.writes.lock().unwrap().clear();
    let step = m.handle_exit(
        &hv,
        0,
        &exit(
            CodeMode::Bits32,
            0x3000,
            &[0xa3, 0x00, 0x00, 0xc0, 0xfe],
            true,
            IOAPIC_BASE,
        ),
    );
    assert_eq!(step, Step::Continue);
    assert_eq!(hv.writes(), vec![vec![(reg::RIP, 0x3005)]]);
    // a2: mov [moffs32], al.
    hv.writes.lock().unwrap().clear();
    m.handle_exit(
        &hv,
        0,
        &exit(
            CodeMode::Bits32,
            0x3100,
            &[0xa2, 0x00, 0x00, 0xc0, 0xfe],
            true,
            IOAPIC_BASE,
        ),
    );
    assert_eq!(hv.writes(), vec![vec![(reg::RIP, 0x3105)]]);
    assert_eq!(
        m.chipset.as_ref().unwrap().host().report().ioapic_accesses,
        5
    );
    // 0x67 with `mov eax, [bx]` (16-bit addressing in a 32-bit segment): three bytes, a dword load.
    hv.writes.lock().unwrap().clear();
    selecting_version(&mut m);
    m.handle_exit(
        &hv,
        0,
        &exit(
            CodeMode::Bits32,
            0x4000,
            &[0x67, 0x8b, 0x07],
            false,
            IOAPIC_BASE + 0x10,
        ),
    );
    assert_eq!(
        hv.writes(),
        vec![vec![(0, 0x0017_0020), (reg::RIP, 0x4003)]]
    );
}

#[test]
fn the_same_bytes_in_a_32_bit_guest_are_not_taken_for_a_rex_prefix() {
    // 0x48 is `dec eax` in 32-bit code: the access is refused, not decoded as a 64-bit load.
    let hv = Hv::new();
    let mut m = monitor();
    let step = m.handle_exit(
        &hv,
        0,
        &exit(
            CodeMode::Bits32,
            0x1000,
            &[0x48, 0x8b, 0x00],
            false,
            IOAPIC_BASE,
        ),
    );
    assert!(ended(&step).contains("not decoded"), "{step:?}");
    assert_eq!(m.mmio_refusals.get("unsupported opcode"), Some(&1));
    assert!(hv.writes().is_empty());
}

#[test]
fn real_mode_code_is_decoded_with_sixteen_bit_defaults_and_wraps_at_64k() {
    let hv = Hv::new();
    let mut m = monitor();
    selecting_version(&mut m);
    // mov ax, [bx] at ip 0xfffe: a 16-bit load that merges into ax (all ones from the chipset), next ip 0.
    let step = m.handle_exit(
        &hv,
        0,
        &exit(
            CodeMode::Bits16,
            0xfffe,
            &[0x8b, 0x07],
            false,
            IOAPIC_BASE + 0x10,
        ),
    );
    assert_eq!(step, Step::Continue);
    assert_eq!(
        hv.writes(),
        vec![vec![(0, 0xffff_ffff_8765_ffff), (reg::RIP, 0)]]
    );
    // 0x66 widens the operand: mov eax, [bx].
    hv.writes.lock().unwrap().clear();
    m.handle_exit(
        &hv,
        0,
        &exit(
            CodeMode::Bits16,
            0x100,
            &[0x66, 0x8b, 0x07],
            false,
            IOAPIC_BASE + 0x10,
        ),
    );
    assert_eq!(hv.writes(), vec![vec![(0, 0x0017_0020), (reg::RIP, 0x103)]]);
}

#[test]
fn the_instruction_pointer_wraps_at_the_top_of_32_bits_and_never_in_64_bit_code() {
    let hv = Hv::new();
    let mut m = monitor();
    // mov [moffs32], eax at eip 0xffff_fffd: five bytes, next eip 2.
    m.handle_exit(
        &hv,
        0,
        &exit(
            CodeMode::Bits32,
            0xffff_fffd,
            &[0xa3, 0x00, 0x00, 0xc0, 0xfe],
            true,
            IOAPIC_BASE,
        ),
    );
    assert_eq!(hv.writes(), vec![vec![(reg::RIP, 2)]]);
    // The same two bytes in 64-bit code at 0xffff_ffff do not wrap.
    hv.writes.lock().unwrap().clear();
    m.handle_exit(
        &hv,
        0,
        &exit(
            CodeMode::Bits64,
            0xffff_ffff,
            &[0x89, 0x08],
            true,
            IOAPIC_BASE,
        ),
    );
    assert_eq!(hv.writes(), vec![vec![(reg::RIP, 0x1_0000_0001)]]);
}

#[test]
fn a_64_bit_instruction_that_ends_past_2_to_the_64_ends_the_run_without_panicking() {
    // Finding F3 of `docs/security-review-2026-12-20.md`.
    let hv = Hv::new();
    let mut m = monitor();
    let top = u64::MAX - 1;
    let step = m.handle_exit(
        &hv,
        0,
        &exit(CodeMode::Bits64, top, &[0x89, 0x08], true, IOAPIC_BASE),
    );
    assert!(ended(&step).contains("overflows"), "{step:?}");
    assert!(
        hv.writes().is_empty(),
        "the guest was not resumed at a wrapped address"
    );
    assert_eq!(
        m.mmio_refusals.get("instruction pointer overflow"),
        Some(&1)
    );
    // One byte less and it is the last representable address.
    let step = m.handle_exit(
        &hv,
        0,
        &exit(
            CodeMode::Bits64,
            u64::MAX - 2,
            &[0x89, 0x08],
            true,
            IOAPIC_BASE,
        ),
    );
    assert_eq!(step, Step::Continue);
    assert_eq!(hv.writes(), vec![vec![(reg::RIP, u64::MAX)]]);
}

// ---- refusals ------------------------------------------------------------------------------------------------------

#[test]
fn a_direction_that_disagrees_with_the_exit_is_refused_and_touches_nothing() {
    let hv = Hv::new();
    for mode in [CodeMode::Bits64, CodeMode::Bits32, CodeMode::Bits16] {
        let mut m = monitor();
        let before = device_state(&m);
        // A store instruction on a read exit.
        let step = m.handle_exit(
            &hv,
            0,
            &exit(mode, 0x1000, &[0x89, 0x08], false, IOAPIC_BASE),
        );
        assert!(
            ended(&step).contains("DirectionMismatch"),
            "{mode:?}: {step:?}"
        );
        // A load instruction on a write exit.
        let step = m.handle_exit(
            &hv,
            0,
            &exit(mode, 0x1000, &[0x8b, 0x00], true, IOAPIC_BASE + 0x10),
        );
        assert!(
            ended(&step).contains("DirectionMismatch"),
            "{mode:?}: {step:?}"
        );
        assert_eq!(m.mmio_refusals.get("direction mismatch"), Some(&2));
        assert_eq!(device_state(&m), before, "no device was touched");
    }
    assert!(hv.writes().is_empty());
}

#[test]
fn truncated_bytes_and_other_refusals_are_counted_by_name_and_end_the_run() {
    let hv = Hv::new();
    let mut m = monitor();
    for (bytes, count) in [
        (vec![0x8b], 1),             // ModRM missing
        (vec![0x0f, 0xb6], 2),       // ModRM missing
        (vec![0xc7, 0x00, 1, 0], 4), // immediate cut short
        (vec![0xf3, 0x8b, 0x00], 3), // rep prefix on a mov
        (vec![0xf0, 0x89, 0x08], 3), // lock
        (vec![0xa4], 1),             // movsb
        (vec![0x8b, 0xc0], 2),       // register operand
    ] {
        let step = m.handle_exit(
            &hv,
            0,
            &exit_with_count(CodeMode::Bits64, 0x1000, &bytes, count, false, IOAPIC_BASE),
        );
        assert!(
            ended(&step).contains("not decoded"),
            "{bytes:02x?}: {step:?}"
        );
    }
    // A write exit for the lock-prefixed store, so that the reasons above are all decoder refusals.
    let expected: Vec<(&str, u64)> = vec![
        ("lock prefix", 1),
        ("register operand", 1),
        ("rep prefix", 1),
        ("string operation", 1),
        ("truncated", 3),
    ];
    let got: Vec<(&str, u64)> = m.mmio_refusals.iter().map(|(k, v)| (*k, *v)).collect();
    assert_eq!(got, expected);
    assert!(hv.writes().is_empty());
}

#[test]
fn an_exit_without_usable_instruction_bytes_is_counted() {
    let hv = Hv::new();
    let mut m = monitor();
    let step = m.handle_exit(
        &hv,
        0,
        &exit_with_count(CodeMode::Bits64, 0, &[], 0, false, IOAPIC_BASE),
    );
    assert!(ended(&step).contains("no instruction bytes"), "{step:?}");
    // A count past the 16-byte buffer is clamped for the old check and refused by the bridge.
    let step = m.handle_exit(
        &hv,
        0,
        &exit_with_count(CodeMode::Bits64, 0, &[0x8b, 0x00], 17, false, IOAPIC_BASE),
    );
    assert!(ended(&step).contains("CountOutOfRange"), "{step:?}");
    assert_eq!(m.mmio_refusals.get("no instruction bytes"), Some(&1));
    assert_eq!(
        m.mmio_refusals.get("instruction byte count out of range"),
        Some(&1)
    );
}

#[test]
fn an_execute_fault_is_not_a_device_access() {
    let hv = Hv::new();
    let mut m = monitor();
    // AccessInfo.AccessType = 2 (execute).
    let mut raw = [0u8; 224];
    raw[0] = 1;
    raw[8] = 0x14;
    raw[31] = 0x20; // Cs.Attributes high byte: Long
    raw[48] = 2;
    raw[52] = 0x8b;
    raw[53] = 0x00;
    raw[68] = 2;
    raw[72..80].copy_from_slice(&IOAPIC_BASE.to_le_bytes());
    let e = ExitContext::from_bytes(&raw);
    let step = m.handle_exit(&hv, 0, &e);
    assert!(ended(&step).contains("NotReadOrWrite"), "{step:?}");
    assert_eq!(m.mmio_refusals.get("not a read or write"), Some(&1));
}

// ---- the report ----------------------------------------------------------------------------------------------------

#[test]
fn the_refusal_counters_appear_in_the_report_only_when_there_was_one() {
    let hv = Hv::new();
    let mut m = monitor();
    // A served access leaves the map empty and the three renderings without the line.
    m.handle_exit(
        &hv,
        0,
        &exit(CodeMode::Bits64, 0x1000, &[0x89, 0x08], true, IOAPIC_BASE),
    );
    let clean = m.report(Ending::Deadline, Duration::ZERO);
    assert!(clean.mmio_refusals.is_empty());
    assert_eq!(clean.mmio_refusals_text(), "");
    for text in [
        clean.diagnostics(),
        clean.summary(),
        clean.verbose_summary(),
    ] {
        assert!(!text.contains("mmio"), "{text}");
    }
    // Two refusals of one reason and one of another.
    for bytes in [&[0x8b][..], &[0x8b][..], &[0xf0, 0x89, 0x08][..]] {
        m.handle_exit(
            &hv,
            0,
            &exit(CodeMode::Bits64, 0x1000, bytes, false, IOAPIC_BASE),
        );
    }
    let report = m.report(Ending::Deadline, Duration::ZERO);
    assert_eq!(
        report.mmio_refusals_text(),
        "mmio refusals: lock prefix 1, truncated 2\n"
    );
    for text in [
        report.diagnostics(),
        report.summary(),
        report.verbose_summary(),
    ] {
        assert!(
            text.contains("mmio refusals: lock prefix 1, truncated 2\n"),
            "{text}"
        );
    }
    // Everything else in the report is what it was without the counters.
    let mut cleared = report.clone();
    cleared.mmio_refusals.clear();
    assert_eq!(
        report
            .diagnostics()
            .replace("mmio refusals: lock prefix 1, truncated 2\n", ""),
        cleared.diagnostics()
    );
    assert_eq!(
        report
            .summary()
            .replace("mmio refusals: lock prefix 1, truncated 2\n", ""),
        cleared.summary()
    );
}

// ---- saturating_counters: begin ----
#[test]
fn the_per_vp_exit_count_saturates_instead_of_overflowing() {
    let hv = Hv::new();
    let mut m = monitor();
    m.vp_exits[0] = u32::MAX - 1;
    let bytes = [0x8b, 0x00];
    for _ in 0..3 {
        let _ = m.handle_exit(
            &hv,
            0,
            &exit(CodeMode::Bits64, 0x1000, &bytes, false, IOAPIC_BASE),
        );
    }
    assert_eq!(m.vp_exits[0], u32::MAX);
}

#[test]
fn the_refusal_counters_saturate_both_where_they_are_counted() {
    let hv = Hv::new();
    let mut m = monitor();
    // No instruction bytes.
    m.mmio_refusals.insert("no instruction bytes", u64::MAX);
    let step = m.handle_exit(
        &hv,
        0,
        &exit_with_count(CodeMode::Bits64, 0, &[], 0, false, IOAPIC_BASE),
    );
    assert!(ended(&step).contains("no instruction bytes"), "{step:?}");
    assert_eq!(m.mmio_refusals.get("no instruction bytes"), Some(&u64::MAX));
    // A decoder refusal (a lock prefix).
    let why = "lock prefix";
    m.mmio_refusals.insert(why, u64::MAX);
    let step = m.handle_exit(
        &hv,
        0,
        &exit(
            CodeMode::Bits64,
            0x1000,
            &[0xf0, 0x89, 0x08],
            true,
            IOAPIC_BASE,
        ),
    );
    assert!(ended(&step).contains("not decoded"), "{step:?}");
    assert_eq!(m.mmio_refusals.get(why), Some(&u64::MAX));
}

/// The MSI path's `pci.dropped` needs a device that raises an undecodable message, which no test rig builds, so it is
/// held by a scan: no guest-driven counter in the exit handlers is incremented with a plain `+= 1`.
#[test]
fn no_guest_driven_counter_in_the_exit_handlers_uses_a_plain_increment() {
    let source = include_str!("../exits.rs");
    for (n, line) in source.lines().enumerate() {
        assert!(!line.contains("+= 1"), "exits.rs line {}: {line}", n + 1);
    }
}
// ---- saturating_counters: end ----

// ---- mmio_string: begin ----
// String MMIO (`movs`, `stos` against a device window) through the memory arm: the pure logic is tested in
// `vm/mmio_string/tests.rs`; these tests drive the hook with a scripted register file.

/// A hypervisor with named registers: the general-purpose file, `RFLAGS`, `CR0` and segment bases. Records register writes.
struct StringHv {
    regs: [u64; 16],
    rflags: u64,
    cr0: u64,
    es_base: u64,
    ds_base: u64,
    /// `get_registers` calls allowed before it starts failing.
    reads_allowed: Mutex<u32>,
    writes: Mutex<Vec<Write>>,
}

impl StringHv {
    fn new() -> Self {
        Self {
            regs: [0; 16],
            rflags: 0x2,
            cr0: 1,
            es_base: 0,
            ds_base: 0,
            reads_allowed: Mutex::new(u32::MAX),
            writes: Mutex::new(Vec::new()),
        }
    }

    fn writes(&self) -> Vec<Write> {
        self.writes.lock().unwrap().clone()
    }
}

impl Hypervisor for StringHv {
    fn run_once(&self, _vp: u32) -> Result<Run, HResult> {
        Err(HResult(-1))
    }
    fn cancel(&self, _vp: u32) {}
    fn set_registers(&self, _vp: u32, registers: &[(u32, RegisterValue)]) -> Result<(), HResult> {
        self.writes
            .lock()
            .unwrap()
            .push(registers.iter().map(|r| (r.0, r.1.as_u64())).collect());
        Ok(())
    }
    fn post_synic_message(&self, _vp: u32, _sint: u32, _message: &[u8]) -> Result<(), HResult> {
        Ok(())
    }
    fn signal_synic_event(&self, _vp: u32, _sint: u8, _flag: u16) -> Result<bool, HResult> {
        Ok(true)
    }
    fn get_registers(&self, _vp: u32, names: &[u32]) -> Result<Vec<RegisterValue>, HResult> {
        {
            let mut left = self.reads_allowed.lock().unwrap();
            if *left == 0 {
                return Err(HResult(-1));
            }
            *left -= 1;
        }
        Ok(names
            .iter()
            .map(|&n| match n {
                reg::RFLAGS => RegisterValue::from_u64(self.rflags),
                reg::CR0 => RegisterValue::from_u64(self.cr0),
                reg::ES => RegisterValue::segment(self.es_base, 0xffff_ffff, 0x10, 0xc093),
                reg::DS => RegisterValue::segment(self.ds_base, 0xffff_ffff, 0x10, 0xc093),
                reg::CS | reg::SS | reg::FS | reg::GS => {
                    RegisterValue::segment(0, 0xffff_ffff, 8, 0xc09b)
                }
                n if n < 16 => RegisterValue::from_u64(self.regs[n as usize]),
                _ => RegisterValue::from_u64(0),
            })
            .collect())
    }
}

const RAX: usize = 0;
const RCX: usize = 1;
const RSI: usize = 6;
const RDI: usize = 7;

fn string_hv(rax: u64, rcx: u64, rsi: u64, rdi: u64) -> StringHv {
    let mut hv = StringHv::new();
    hv.regs[RAX] = rax;
    hv.regs[RCX] = rcx;
    hv.regs[RSI] = rsi;
    hv.regs[RDI] = rdi;
    hv
}

#[test]
fn rep_stosd_to_the_ioapic_window_in_32_bit_code_is_emulated() {
    let hv = string_hv(0x1234_5678, 2, 0, IOAPIC_BASE + 0x10);
    let mut a = monitor();
    let mut b = monitor();
    let rip = 0x4000;
    let step = a.handle_exit(
        &hv,
        0,
        &exit(
            CodeMode::Bits32,
            rip,
            &[0xf3, 0xab],
            true,
            IOAPIC_BASE + 0x10,
        ),
    );
    assert_eq!(step, Step::Continue);
    // The twin did the two stores by hand.
    assert!(b.mmio_store(IOAPIC_BASE + 0x10, 4, 0x1234_5678));
    assert!(b.mmio_store(IOAPIC_BASE + 0x14, 4, 0x1234_5678));
    assert_eq!(device_state(&a), device_state(&b));
    assert_eq!(
        hv.writes(),
        vec![vec![
            (reg::RCX, 0),
            (reg::RDI, IOAPIC_BASE + 0x18),
            (reg::RIP, rip + 2)
        ]]
    );
    assert!(a.mmio_refusals.is_empty());
    assert_eq!(a.mmio_string_elements, 2);
}

#[test]
fn rep_movsw_from_ram_to_the_hpet_in_16_bit_code_uses_the_segment_bases_and_wraps_rip() {
    let mut hv = string_hv(0, 2, 0x10, 0x20);
    hv.ds_base = 0x2000;
    hv.es_base = HPET_BASE + 0x100 - 0x20;
    let mut a = monitor();
    let mut b = monitor();
    a.memory.write(0x2010, &[0x34, 0x12, 0x78, 0x56]);
    let rip = 0xfffe; // the 2-byte instruction ends at 0x1_0000, which wraps to 0 in 16-bit code
    let step = a.handle_exit(
        &hv,
        0,
        &exit(
            CodeMode::Bits16,
            rip,
            &[0xf3, 0xa5],
            true,
            HPET_BASE + 0x100,
        ),
    );
    assert_eq!(step, Step::Continue);
    assert!(b.mmio_store(HPET_BASE + 0x100, 2, 0x1234));
    assert!(b.mmio_store(HPET_BASE + 0x102, 2, 0x5678));
    assert_eq!(device_state(&a), device_state(&b));
    assert_eq!(
        hv.writes(),
        vec![vec![
            (reg::RCX, 0),
            (reg::RSI, 0x14),
            (reg::RDI, 0x24),
            (reg::RIP, 0)
        ]]
    );
    assert_eq!(a.mmio_string_elements, 2);
}

#[test]
fn rep_movsb_from_the_hpet_to_ram_reads_the_device_and_writes_the_guest() {
    let hv = string_hv(0, 4, HPET_BASE, 0x500);
    let mut a = monitor();
    let mut b = monitor();
    let step = a.handle_exit(
        &hv,
        0,
        &exit(CodeMode::Bits32, 0x100, &[0xf3, 0xa4], false, HPET_BASE),
    );
    assert_eq!(step, Step::Continue);
    let expected: Vec<u8> = (0..4)
        .map(|k| u8::try_from(b.mmio_load(HPET_BASE + k, 1).unwrap()).unwrap())
        .collect();
    assert_eq!(a.memory.read(0x500, 4).unwrap(), expected);
    assert_eq!(a.memory.read(0x504, 1).unwrap(), vec![0]);
    assert_eq!(device_state(&a), device_state(&b));
    assert_eq!(
        hv.writes(),
        vec![vec![
            (reg::RCX, 0),
            (reg::RSI, HPET_BASE + 4),
            (reg::RDI, 0x504),
            (reg::RIP, 0x102)
        ]]
    );
}

#[test]
fn a_string_exit_that_runs_off_the_device_page_stops_with_the_registers_and_no_rip() {
    // `rep stosd` over the end of the I/O APIC page: two elements fit, the third is outside every device.
    let hv = string_hv(7, 5, 0, IOAPIC_BASE + 0xff8);
    let mut m = monitor();
    let step = m.handle_exit(
        &hv,
        0,
        &exit(
            CodeMode::Bits32,
            0x100,
            &[0xf3, 0xab],
            true,
            IOAPIC_BASE + 0xff8,
        ),
    );
    assert_eq!(step, Step::Continue);
    assert_eq!(
        hv.writes(),
        vec![vec![(reg::RCX, 3), (reg::RDI, IOAPIC_BASE + 0x1000)]]
    );
    assert_eq!(m.mmio_string_elements, 2);
    assert!(m.mmio_refusals.is_empty(), "a stop is not a refusal");
}

#[test]
fn string_mmio_refusals_are_counted_by_reason_and_end_the_run() {
    // Paging on.
    let mut hv = string_hv(0, 1, 0, IOAPIC_BASE);
    hv.cr0 = 1 << 31 | 1;
    let mut m = monitor();
    let step = m.handle_exit(
        &hv,
        0,
        &exit(CodeMode::Bits32, 0, &[0xf3, 0xab], true, IOAPIC_BASE),
    );
    assert!(ended(&step).contains("not emulated"), "{step:?}");
    assert_eq!(m.mmio_refusals.get("string mmio: paging on"), Some(&1));
    assert_eq!(m.mmio_string_elements, 0);
    // A `stos` the exit reports as a read.
    let hv = string_hv(0, 1, 0, IOAPIC_BASE);
    let step = m.handle_exit(
        &hv,
        0,
        &exit(CodeMode::Bits32, 0, &[0xf3, 0xab], false, IOAPIC_BASE),
    );
    assert!(ended(&step).contains("not emulated"), "{step:?}");
    assert_eq!(
        m.mmio_refusals.get("string mmio: direction mismatch"),
        Some(&1)
    );
    // The exit's address is not the one the registers give.
    let step = m.handle_exit(
        &hv,
        0,
        &exit(CodeMode::Bits32, 0, &[0xf3, 0xab], true, IOAPIC_BASE + 4),
    );
    assert!(ended(&step).contains("not emulated"), "{step:?}");
    assert_eq!(
        m.mmio_refusals.get("string mmio: address mismatch"),
        Some(&1)
    );
    // The second register read fails.
    let hv = string_hv(0, 1, 0, IOAPIC_BASE);
    *hv.reads_allowed.lock().unwrap() = 1;
    let step = m.handle_exit(
        &hv,
        0,
        &exit(CodeMode::Bits32, 0, &[0xf3, 0xab], true, IOAPIC_BASE),
    );
    assert!(ended(&step).contains("not emulated"), "{step:?}");
    assert_eq!(
        m.mmio_refusals.get("string mmio: registers unavailable"),
        Some(&1)
    );
    // Device to device: `movsd` from the I/O APIC to the HPET (a read exit).
    let hv = string_hv(0, 1, IOAPIC_BASE, HPET_BASE);
    let step = m.handle_exit(
        &hv,
        0,
        &exit(CodeMode::Bits32, 0, &[0xf3, 0xa5], false, IOAPIC_BASE),
    );
    assert!(ended(&step).contains("not emulated"), "{step:?}");
    assert_eq!(
        m.mmio_refusals.get("string mmio: other side not guest ram"),
        Some(&1)
    );
    assert!(hv.writes().is_empty());
}

#[test]
fn the_other_string_instructions_and_64_bit_string_exits_keep_their_old_refusal() {
    let hv = string_hv(0, 1, IOAPIC_BASE, 0x500);
    let mut m = monitor();
    // `cmpsd`, `lodsd`, `scasd`, `insd`, `outsd` in 32-bit code, and `movsd` in 64-bit code.
    for (mode, bytes) in [
        (CodeMode::Bits32, vec![0xa7]),
        (CodeMode::Bits32, vec![0xad]),
        (CodeMode::Bits32, vec![0xaf]),
        (CodeMode::Bits32, vec![0x6d]),
        (CodeMode::Bits32, vec![0x6f]),
        (CodeMode::Bits64, vec![0xf3, 0xa5]),
    ] {
        let step = m.handle_exit(&hv, 0, &exit(mode, 0x1000, &bytes, false, IOAPIC_BASE));
        assert!(
            ended(&step).contains("not decoded"),
            "{bytes:02x?}: {step:?}"
        );
    }
    assert_eq!(m.mmio_refusals.get("string operation"), Some(&6));
    assert_eq!(m.mmio_refusals.len(), 1);
    assert!(hv.writes().is_empty());
}

#[test]
fn the_string_element_counter_prints_only_when_it_is_not_zero() {
    let hv = string_hv(0x55, 3, 0, IOAPIC_BASE + 0x10);
    let mut m = monitor();
    let clean = m.report(Ending::Deadline, Duration::ZERO);
    assert_eq!(clean.mmio_string_text(), "");
    for text in [
        clean.diagnostics(),
        clean.summary(),
        clean.verbose_summary(),
    ] {
        assert!(!text.contains("mmio string"), "{text}");
    }
    let step = m.handle_exit(
        &hv,
        0,
        &exit(CodeMode::Bits32, 0, &[0xf3, 0xab], true, IOAPIC_BASE + 0x10),
    );
    assert_eq!(step, Step::Continue);
    let report = m.report(Ending::Deadline, Duration::ZERO);
    assert_eq!(report.mmio_string_elements, 3);
    assert_eq!(report.mmio_string_text(), "mmio string elements: 3\n");
    for text in [
        report.diagnostics(),
        report.summary(),
        report.verbose_summary(),
    ] {
        assert!(text.contains("mmio string elements: 3\n"), "{text}");
    }
    // Nothing else in the report changed.
    let mut cleared = report.clone();
    cleared.mmio_string_elements = 0;
    assert_eq!(
        report
            .diagnostics()
            .replace("mmio string elements: 3\n", ""),
        cleared.diagnostics()
    );
    assert_eq!(
        report.summary().replace("mmio string elements: 3\n", ""),
        cleared.summary()
    );
    // The counter saturates.
    m.mmio_string_elements = u64::MAX - 1;
    let step = m.handle_exit(
        &string_hv(0x55, 3, 0, IOAPIC_BASE + 0x10),
        0,
        &exit(CodeMode::Bits32, 0, &[0xf3, 0xab], true, IOAPIC_BASE + 0x10),
    );
    assert_eq!(step, Step::Continue);
    assert_eq!(m.mmio_string_elements, u64::MAX);
}
// ---- mmio_string: end ----

// ---- BEGIN round 5 survivors ----
// docs/mutation-audit-round5-2026-12-20.md rows 4, 7 and 8 (lines of 0ce67e9 in `mmio_string.rs`).

/// `rep stosd` of 0x1234_5678 over two I/O APIC dwords starting at `IOAPIC_BASE + 0x14`, with `rflags`; the registers
/// written back and the device state, against a twin that did the two stores by hand in `order`.
fn stosd_pair(rflags: u64, order: [u64; 2], rdi_after: u64) {
    let mut hv = string_hv(0x1234_5678, 2, 0, IOAPIC_BASE + 0x14);
    hv.rflags = rflags;
    let mut a = monitor();
    let mut b = monitor();
    let step = a.handle_exit(
        &hv,
        0,
        &exit(
            CodeMode::Bits32,
            0x4000,
            &[0xf3, 0xab],
            true,
            IOAPIC_BASE + 0x14,
        ),
    );
    assert_eq!(step, Step::Continue);
    for at in order {
        assert!(b.mmio_store(IOAPIC_BASE + at, 4, 0x1234_5678));
    }
    assert_eq!(device_state(&a), device_state(&b), "rflags {rflags:#x}");
    assert_eq!(
        hv.writes(),
        vec![vec![
            (reg::RCX, 0),
            (reg::RDI, rdi_after),
            (reg::RIP, 0x4002)
        ]],
        "rflags {rflags:#x}"
    );
}

// mmio_string.rs:50 `RFLAGS_DF` `1 << 10` -> `1 << 11` and `0 << 10`: bit 10 of RFLAGS, and only it, walks the string down.
#[test]
fn df_in_rflags_makes_the_string_instruction_walk_down() {
    // DF set (bit 10): elements at +0x14 then +0x10, `rdi` ends at +0x0c.
    stosd_pair(0x402, [0x14, 0x10], IOAPIC_BASE + 0xc);
    // Bit 11 (OF) set and DF clear: up.
    stosd_pair(0x802, [0x14, 0x18], IOAPIC_BASE + 0x1c);
    // Neither: up.
    stosd_pair(0x002, [0x14, 0x18], IOAPIC_BASE + 0x1c);
}

// mmio_string.rs:518 `mode64: false` -> `true` in the request: in 32-bit code the linear address wraps at 4 GiB.
#[test]
fn a_32_bit_string_exit_wraps_the_linear_address_at_4_gib() {
    // ES base 0xFFFF_FFF0 plus an offset of 0xFEC0_0020 is 0x1_FEC0_0010, which wraps to the I/O APIC's IOWIN.
    let mut hv = string_hv(0x55aa, 1, 0, 0xfec0_0020);
    hv.es_base = 0xffff_fff0;
    let mut a = monitor();
    let mut b = monitor();
    let step = a.handle_exit(
        &hv,
        0,
        &exit(
            CodeMode::Bits32,
            0x100,
            &[0xf3, 0xab],
            true,
            IOAPIC_BASE + 0x10,
        ),
    );
    assert_eq!(step, Step::Continue, "{:?}", a.mmio_refusals);
    assert!(a.mmio_refusals.is_empty());
    assert!(b.mmio_store(IOAPIC_BASE + 0x10, 4, 0x55aa));
    assert_eq!(device_state(&a), device_state(&b));
    assert_eq!(a.mmio_string_elements, 1);
}

// mmio_string.rs:418 (`out.copy_from_slice(&bytes)`) and :421 (`_ => false` -> `true`) in `MonitorStringEnv::ram_read`:
// a `movs` from guest RAM to a device delivers the bytes that are in RAM, and a source outside guest memory is refused
// before the device is touched.
#[test]
fn a_string_store_from_guest_ram_delivers_the_bytes_and_a_source_past_ram_is_refused() {
    // The I/O APIC's index register takes the value, and the report shows it; a twin that stored zero differs.
    let mut a = monitor();
    let mut b = monitor();
    let mut zero = monitor();
    a.memory.write(0x2000, &1u32.to_le_bytes());
    let hv = string_hv(0, 1, 0x2000, IOAPIC_BASE);
    let step = a.handle_exit(
        &hv,
        0,
        &exit(CodeMode::Bits32, 0x100, &[0xf3, 0xa5], true, IOAPIC_BASE),
    );
    assert_eq!(step, Step::Continue);
    assert!(b.mmio_store(IOAPIC_BASE, 4, 1));
    assert!(zero.mmio_store(IOAPIC_BASE, 4, 0));
    // The index register selects what the data window reads: version for 1, the id for 0.
    let (read_a, read_b, read_zero) = (
        a.mmio_load(IOAPIC_BASE + 0x10, 4),
        b.mmio_load(IOAPIC_BASE + 0x10, 4),
        zero.mmio_load(IOAPIC_BASE + 0x10, 4),
    );
    assert_ne!(
        read_b, read_zero,
        "the control: the window shows what was stored"
    );
    assert_eq!(read_a, read_b);
    assert_eq!(device_state(&a), device_state(&b));
    assert_eq!(
        hv.writes(),
        vec![vec![
            (reg::RCX, 0),
            (reg::RSI, 0x2004),
            (reg::RDI, IOAPIC_BASE + 4),
            (reg::RIP, 0x102)
        ]]
    );

    // The source is past the end of guest memory (1 MiB): refused, counted, and the device is untouched.
    let mut m = monitor();
    let fresh = device_state(&monitor());
    let hv = string_hv(0, 1, 0x20_0000, IOAPIC_BASE);
    let step = m.handle_exit(
        &hv,
        0,
        &exit(CodeMode::Bits32, 0x100, &[0xf3, 0xa5], true, IOAPIC_BASE),
    );
    assert!(ended(&step).contains("not emulated"), "{step:?}");
    assert_eq!(
        m.mmio_refusals.get("string mmio: other side not guest ram"),
        Some(&1)
    );
    assert_eq!(device_state(&m), fresh);
    assert!(hv.writes().is_empty());
    // The same one byte before the end of memory with a 4-byte element: also outside.
    let mut m = monitor();
    let hv = string_hv(0, 1, (1 << 20) - 1, IOAPIC_BASE);
    let step = m.handle_exit(
        &hv,
        0,
        &exit(CodeMode::Bits32, 0x100, &[0xf3, 0xa5], true, IOAPIC_BASE),
    );
    assert!(ended(&step).contains("not emulated"), "{step:?}");
    assert_eq!(device_state(&m), fresh);
}
// ---- END round 5 survivors ----

#[test]
fn every_exit_is_tallied_by_kind_and_a_memory_exit_by_its_address() {
    let mut m = monitor();
    let mut hv = Hv::new();
    hv.regs[3] = IOAPIC_BASE;
    let load = exit(CodeMode::Bits32, 0x1000, &[0x8b, 0x03], false, IOAPIC_BASE);
    m.handle_exit(&hv, 0, &load);
    m.handle_exit(&hv, 0, &load);
    assert_eq!((m.tally.memory, m.tally.port_io, m.tally.other), (2, 0, 0));
    assert_eq!(m.tally.memory_addresses[&IOAPIC_BASE], 2);
}
