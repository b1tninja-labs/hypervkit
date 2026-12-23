#![allow(clippy::doc_markdown)]
//! Delivers one message into a guest's SynIC message slot and has the guest read it back.
//!
//! `#[ignore]`: creates a hypervisor partition and a virtual processor. The owner approved SynIC message delivery in
//! chat on 2026-12-17. Run on purpose: `cargo test -p hypervkit-whv --test synic -- --ignored --nocapture`.
//!
//! Guest (real mode, 32-bit operands): enable the SynIC (SCONTROL, SIMP at GPA 0x2000, SIEFP at 0x3000, SINT2 unmasked),
//! `out 0x80` ("ready"); the host posts a message to SINT 2; the guest polls slot 2 (GPA 0x2200) until its type is
//! non-zero, copies the header and the first payload dword to 0x100.., `out 0x81`, `hlt`.

use hypervkit_whv::{
    EXIT_IO_PORT, GuestMemory, Partition, RegisterValue, Run, hypervisor_present, reg,
};
use std::time::Duration;

const DS: u32 = 0x15;
const SYNTHETIC_FEATURES_BANKS: u32 = 0x0000_100C;
const LOCAL_APIC_EMULATION_MODE: u32 = 0x0000_1005;
/// HypervisorPresent 0, Hv1 1, AccessSynicRegs 4, AccessSyntheticTimerRegs 5, AccessIntrCtrlRegs 6,
/// AccessHypercallRegs 7, AccessVpIndex 8.
const FEATURES: u64 = 0x1f3;

fn wrmsr(msr: u32, value: u32, program: &mut Vec<u8>) {
    program.extend([0x66, 0xB9]);
    program.extend(msr.to_le_bytes());
    program.extend([0x66, 0xB8]);
    program.extend(value.to_le_bytes());
    program.extend([0x66, 0xBA, 0, 0, 0, 0]);
    program.extend([0x0F, 0x30]);
}

fn copy_dword(from: u16, to: u16, program: &mut Vec<u8>) {
    program.extend([0x66, 0xA1]);
    program.extend(from.to_le_bytes());
    program.extend([0x66, 0xA3]);
    program.extend(to.to_le_bytes());
}

fn word(bytes: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap())
}

#[test]
#[ignore = "creates a hypervisor partition and a virtual processor on the host; run on purpose"]
fn a_posted_message_reaches_the_guest_slot() {
    assert_eq!(hypervisor_present(), Ok(true));
    let mut program = Vec::new();
    wrmsr(0x4000_0080, 1, &mut program); // SCONTROL enable
    wrmsr(0x4000_0083, 0x2001, &mut program); // SIMP: page at 0x2000, enabled
    wrmsr(0x4000_0082, 0x3001, &mut program); // SIEFP: page at 0x3000, enabled
    wrmsr(0x4000_0092, 0x50, &mut program); // SINT2: vector 0x50, unmasked
    program.extend([0xB0, 0x00, 0xE6, 0x80]); // out 0x80 (ready) -- 4 bytes, resume at +4
    let poll = program.len();
    program.extend([0x66, 0xA1, 0x00, 0x22]); // mov eax,[0x2200]
    program.extend([0x66, 0x83, 0xF8, 0x00]); // cmp eax,0
    program.extend([0x74, 0xF6]); // je poll
    assert_eq!(program.len() - poll, 10);
    copy_dword(0x2200, 0x100, &mut program);
    copy_dword(0x2204, 0x104, &mut program);
    copy_dword(0x2208, 0x108, &mut program);
    copy_dword(0x220C, 0x10C, &mut program);
    copy_dword(0x2210, 0x110, &mut program);
    program.extend([0xB0, 0x01, 0xE6, 0x81, 0xF4]);
    let mut memory = GuestMemory::new(0x4000).expect("host memory");
    assert!(memory.write(0, &program));
    let partition = Partition::create().expect("create");
    partition.set_processor_count(1).expect("processor count");
    partition
        .set_property_raw(LOCAL_APIC_EMULATION_MODE, &1u32.to_le_bytes())
        .expect("apic mode");
    let mut buffer = [0u8; 16];
    buffer[..4].copy_from_slice(&1u32.to_le_bytes());
    buffer[8..].copy_from_slice(&FEATURES.to_le_bytes());
    partition
        .set_property_raw(SYNTHETIC_FEATURES_BANKS, &buffer)
        .expect("features");
    partition.setup().expect("setup");
    partition.map_gpa(&mut memory, 0).expect("map gpa");
    partition.create_vp(0).expect("create vp");
    partition
        .set_registers(
            0,
            &[
                (reg::RAX, RegisterValue::from_u64(0)),
                (reg::RIP, RegisterValue::from_u64(0)),
                (reg::RFLAGS, RegisterValue::from_u64(2)),
                (reg::CS, RegisterValue::segment(0, 0xffff, 0, 0x9b)),
                (DS, RegisterValue::segment(0, 0xffff, 0, 0x93)),
            ],
        )
        .expect("registers");

    let first = partition.run_bounded(0, Duration::from_secs(3));
    eprintln!("first run: {first:?}");
    let Ok(Run::Exited(ready)) = first else {
        panic!("guest did not reach the ready port");
    };
    assert_eq!(ready.reason, EXIT_IO_PORT);
    assert_eq!(ready.port, 0x80);

    // HV_MESSAGE: type u32 (1), payload size u8 (8), flags u8, reserved u16, sender u64, payload (240 bytes).
    let mut message = [0u8; 256];
    message[..4].copy_from_slice(&1u32.to_le_bytes());
    message[4] = 8;
    message[8..16].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
    message[16..24].copy_from_slice(&0xAABB_CCDD_EEFF_0011u64.to_le_bytes());
    let posted = partition.post_synic_message(0, 2, &message);
    eprintln!("post message to sint 2: {posted:?}");

    partition
        .set_registers(0, &[(reg::RIP, RegisterValue::from_u64(ready.rip + 2))])
        .expect("resume rip");
    let second = partition.run_bounded(0, Duration::from_secs(3));
    eprintln!("second run: {second:?}");
    let stored = memory.read(0x100, 0x20);
    partition.delete_vp(0).expect("delete vp");
    drop(partition);
    drop(memory);
    posted.expect("post");
    let stored = stored.expect("read");
    eprintln!(
        "slot header: type={:#x} size/flags={:#x} sender={:#x}:{:#x}; payload dword0={:#x}",
        word(&stored, 0),
        word(&stored, 1),
        word(&stored, 3),
        word(&stored, 2),
        word(&stored, 4)
    );
    assert!(
        matches!(second, Ok(Run::Exited(_))),
        "guest did not finish: {second:?}"
    );
    assert_eq!(word(&stored, 0), 1);
    assert_eq!(word(&stored, 4), 0xEEFF_0011);
}
