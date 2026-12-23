#![allow(clippy::doc_markdown)]
//! Sets up the hypercall page in a guest and calls HvSignalEvent through it.
//!
//! `#[ignore]`: creates a hypervisor partition and a virtual processor. The owner approved this in chat on 2026-12-17.
//! Run on purpose: `cargo test -p hypervkit-whv --test hypercall -- --ignored --nocapture`.
//!
//! The guest writes GUEST_OS_ID and the HYPERCALL MSR (page at GPA 0x1000), copies the first dword of that page to
//! 0x100, signals "ready" on port 0x80, then calls the page with a fast HvSignalEvent (0x1005D) for connection 0x77,
//! stores EAX at 0x120 and signals port 0x81. The host enables hypercall and unknown-SynIC-connection exits, so a
//! hypercall may reach the host as an exit instead of being answered by the hypervisor.

use hypervkit_whv::{
    EXIT_HYPERCALL, EXIT_IO_PORT, GuestMemory, Partition, RegisterValue, Run, hypervisor_present,
    reg,
};
use std::time::Duration;

const DS: u32 = 0x15;
const EXTENDED_VM_EXITS: u32 = 0x0000_0001;
const SYNTHETIC_FEATURES_BANKS: u32 = 0x0000_100C;
const LOCAL_APIC_EMULATION_MODE: u32 = 0x0000_1005;
const FEATURES: u64 = 0x1f3;
/// `HypercallExit` (bit 5) and `UnknownSynicConnection` (bit 10) of `WHV_EXTENDED_VM_EXITS`.
const EXITS: u64 = (1 << 5) | (1 << 10);

fn wrmsr(msr: u32, value: u32, program: &mut Vec<u8>) {
    program.extend([0x66, 0xB9]);
    program.extend(msr.to_le_bytes());
    program.extend([0x66, 0xB8]);
    program.extend(value.to_le_bytes());
    program.extend([0x66, 0xBA, 0, 0, 0, 0]);
    program.extend([0x0F, 0x30]);
}

fn word(bytes: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap())
}

#[test]
#[ignore = "creates a hypervisor partition and a virtual processor on the host; run on purpose"]
fn the_guest_calls_hv_signal_event_through_the_hypercall_page() {
    assert_eq!(hypervisor_present(), Ok(true));
    let mut program = Vec::new();
    wrmsr(0x4000_0000, 1, &mut program); // GUEST_OS_ID
    wrmsr(0x4000_0001, 0x1001, &mut program); // HYPERCALL: page 1 (GPA 0x1000), enabled
    program.extend([0x66, 0xA1, 0x00, 0x10]); // mov eax,[0x1000]
    program.extend([0x66, 0xA3, 0x00, 0x01]); // mov [0x100],eax
    program.extend([0xB0, 0x00, 0xE6, 0x80]); // out 0x80 (ready)
    program.extend([0x66, 0xB9, 0x77, 0, 0, 0]); // mov ecx,0x77 (connection id)
    program.extend([0x66, 0xB8, 0x5D, 0x00, 0x01, 0x00]); // mov eax,0x1005D (fast HvSignalEvent)
    program.extend([0x66, 0xBA, 0, 0, 0, 0]); // mov edx,0
    program.extend([0x66, 0xBB, 0, 0, 0, 0]); // mov ebx,0
    let call_end = program.len() + 3;
    let rel = u16::try_from(0x1000 - call_end).unwrap();
    program.push(0xE8); // call 0x1000
    program.extend(rel.to_le_bytes());
    program.extend([0x66, 0xA3, 0x20, 0x01]); // mov [0x120],eax
    program.extend([0xB0, 0x01, 0xE6, 0x81, 0xF4]); // out 0x81, hlt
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
    let exits = partition.set_property_raw(EXTENDED_VM_EXITS, &EXITS.to_le_bytes());
    eprintln!("extended vm exits {EXITS:#x}: {exits:?}");
    partition.setup().expect("setup");
    partition.map_gpa(&mut memory, 0).expect("map gpa");
    partition.create_vp(0).expect("create vp");
    partition
        .set_registers(
            0,
            &[
                (reg::RAX, RegisterValue::from_u64(0)),
                (reg::RIP, RegisterValue::from_u64(0)),
                (reg::RSP, RegisterValue::from_u64(0x800)),
                (reg::RFLAGS, RegisterValue::from_u64(2)),
                (reg::CS, RegisterValue::segment(0, 0xffff, 0, 0x9b)),
                (DS, RegisterValue::segment(0, 0xffff, 0, 0x93)),
                (reg::SS, RegisterValue::segment(0, 0xffff, 0, 0x93)),
            ],
        )
        .expect("registers");

    let mut finished = false;
    for step in 0..6 {
        let run = partition.run_bounded(0, Duration::from_secs(3));
        eprintln!("run {step}: {run:?}");
        let Ok(Run::Exited(exit)) = run else { break };
        if exit.reason == EXIT_IO_PORT && exit.port == 0x80 {
            let page = memory.read(0x1000, 16).expect("page");
            eprintln!("hypercall page after the MSR write, host view: {page:02x?}");
            partition
                .set_registers(0, &[(reg::RIP, RegisterValue::from_u64(exit.rip + 2))])
                .expect("resume");
        } else if exit.reason == EXIT_IO_PORT && exit.port == 0x81 {
            finished = true;
            break;
        } else if exit.reason == EXIT_HYPERCALL {
            let w = exit.union_words;
            eprintln!(
                "hypercall exit at rip {:#x}: rax={:#x} rbx={:#x} rcx={:#x} rdx={:#x} r8={:#x} rsi={:#x} rdi={:#x}",
                exit.rip, w[0], w[1], w[2], w[3], w[4], w[5], w[6]
            );
            // Answer HV_STATUS_SUCCESS and step over the 3-byte vmcall/vmmcall.
            partition
                .set_registers(
                    0,
                    &[
                        (reg::RAX, RegisterValue::from_u64(0)),
                        (reg::RIP, RegisterValue::from_u64(exit.rip + 3)),
                    ],
                )
                .expect("answer hypercall");
        } else {
            eprintln!("unexpected exit {exit:?}");
            break;
        }
    }
    let stored = memory.read(0x100, 0x30);
    partition.delete_vp(0).expect("delete vp");
    drop(partition);
    drop(memory);
    let stored = stored.expect("read");
    eprintln!(
        "first dword of the page seen by the guest: {:#x}",
        word(&stored, 0)
    );
    eprintln!("EAX after the call: {:#x}", word(&stored, 8));
    eprintln!("finished: {finished}");
}
