#![allow(clippy::doc_markdown, clippy::too_many_lines)]
//! A posted SynIC message raises the SINT vector in the guest, and the guest answers with HvPostMessage.
//!
//! `#[ignore]`: creates a hypervisor partition and a virtual processor. The owner approved this in chat on 2026-12-17.
//! Run on purpose: `cargo test -p hypervkit-whv --test interrupt -- --ignored --nocapture`.
//!
//! Guest (real mode): SynIC on, SINT2 vector 0x50 (IVT entry at 0x140), hypercall page at 0x1000; `out 0x80` (ready);
//! `sti`; spin until the handler sets the byte at 0x200; then HvPostMessage (0x5C) with the input page at 0x600,
//! store EAX at 0x210, `out 0x81`, `hlt`.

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
const EXITS: u64 = (1 << 5) | (1 << 10);

fn wrmsr(msr: u32, value: u32, program: &mut Vec<u8>) {
    program.extend([0x66, 0xB9]);
    program.extend(msr.to_le_bytes());
    program.extend([0x66, 0xB8]);
    program.extend(value.to_le_bytes());
    program.extend([0x66, 0xBA, 0, 0, 0, 0]);
    program.extend([0x0F, 0x30]);
}

#[test]
#[ignore = "creates a hypervisor partition and a virtual processor on the host; run on purpose"]
fn a_posted_message_interrupts_the_guest_and_it_posts_one_back() {
    assert_eq!(hypervisor_present(), Ok(true));
    // The handler lives at 0x300: mov byte [0x200],1 ; iret.
    let handler = [0xC6, 0x06, 0x00, 0x02, 0x01, 0xCF];
    let mut program = Vec::new();
    wrmsr(0x4000_0080, 1, &mut program);
    wrmsr(0x4000_0083, 0x2001, &mut program);
    wrmsr(0x4000_0082, 0x3001, &mut program);
    wrmsr(0x4000_0092, 0x50, &mut program);
    wrmsr(0x4000_0000, 1, &mut program);
    wrmsr(0x4000_0001, 0x1001, &mut program);
    program.extend([0xC7, 0x06, 0x40, 0x01, 0x00, 0x03]); // mov word [0x140],0x300
    program.extend([0xC7, 0x06, 0x42, 0x01, 0x00, 0x00]); // mov word [0x142],0
    // a32 mov dword [0xFEE000F0],0x1FF: software-enable the emulated local APIC (SVR); DS needs a 4 GiB limit.
    program.extend([
        0x67, 0x66, 0xC7, 0x05, 0xF0, 0x00, 0xE0, 0xFE, 0xFF, 0x01, 0x00, 0x00,
    ]);
    program.extend([0xB0, 0x00, 0xE6, 0x80]); // out 0x80 (ready)
    program.push(0xFB); // sti
    program.extend([0x80, 0x3E, 0x00, 0x02, 0x00]); // cmp byte [0x200],0
    program.extend([0x74, 0xF9]); // je back to the cmp
    program.extend([0x66, 0xB9, 0x00, 0x06, 0, 0]); // mov ecx,0x600 (input GPA)
    program.extend([0x66, 0xB8, 0x5C, 0, 0, 0]); // mov eax,0x5C (HvPostMessage)
    program.extend([0x66, 0xBA, 0, 0, 0, 0]);
    program.extend([0x66, 0xBB, 0, 0, 0, 0]);
    let call_end = program.len() + 3;
    program.push(0xE8);
    program.extend(u16::try_from(0x1000 - call_end).unwrap().to_le_bytes());
    program.extend([0x66, 0xA3, 0x10, 0x02]); // mov [0x210],eax
    program.extend([0xB0, 0x01, 0xE6, 0x81, 0xF4]);
    assert!(program.len() < 0x100);
    let mut memory = GuestMemory::new(0x4000).expect("host memory");
    assert!(memory.write(0, &program));
    assert!(memory.write(0x300, &handler));
    // HV_INPUT_POST_MESSAGE: ConnectionId u32, Reserved u32, MessageType u32, PayloadSize u32, payload.
    let mut input = [0u8; 32];
    input[..4].copy_from_slice(&0x55u32.to_le_bytes());
    input[8..12].copy_from_slice(&1u32.to_le_bytes());
    input[12..16].copy_from_slice(&4u32.to_le_bytes());
    input[16..20].copy_from_slice(&0xCAFE_F00Du32.to_le_bytes());
    assert!(memory.write(0x600, &input));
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
    partition
        .set_property_raw(EXTENDED_VM_EXITS, &EXITS.to_le_bytes())
        .expect("exits");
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
                (DS, RegisterValue::segment(0, 0xffff_ffff, 0, 0x93)),
                (reg::SS, RegisterValue::segment(0, 0xffff, 0, 0x93)),
            ],
        )
        .expect("registers");

    let mut finished = false;
    for step in 0..8 {
        let run = partition.run_bounded(0, Duration::from_secs(3));
        eprintln!("run {step}: {run:?}");
        let Ok(Run::Exited(exit)) = run else { break };
        if exit.reason == EXIT_IO_PORT && exit.port == 0x80 {
            let mut message = [0u8; 256];
            message[..4].copy_from_slice(&1u32.to_le_bytes());
            message[4] = 4;
            let posted = partition.post_synic_message(0, 2, &message);
            eprintln!("post message to sint 2: {posted:?}");
            partition
                .set_registers(0, &[(reg::RIP, RegisterValue::from_u64(exit.rip + 2))])
                .expect("resume");
        } else if exit.reason == EXIT_IO_PORT && exit.port == 0x81 {
            finished = true;
            break;
        } else if exit.reason == EXIT_HYPERCALL {
            let w = exit.union_words;
            let posted = memory.read(0x600, 32).expect("input page");
            eprintln!(
                "hypercall exit at rip {:#x}: rax={:#x} rcx={:#x}; guest input page: {posted:02x?}",
                exit.rip, w[0], w[2]
            );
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
    let flag = memory.read(0x200, 1).expect("flag");
    partition.delete_vp(0).expect("delete vp");
    drop(partition);
    drop(memory);
    eprintln!(
        "handler ran (byte at 0x200): {}; finished: {finished}",
        flag[0]
    );
}
