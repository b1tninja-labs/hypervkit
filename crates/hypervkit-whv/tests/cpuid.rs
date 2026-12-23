#![allow(clippy::doc_markdown)]
//! Asks the guest's own CPUID for the Hyper-V interface leaves on a default partition and records what comes back.
//!
//! `#[ignore]`: creates a hypervisor partition and a virtual processor. The owner approved this step in chat on
//! 2026-12-17. Run on purpose: `cargo test -p hypervkit-whv --test cpuid -- --ignored --nocapture`.
//!
//! Guest (real mode, 16-bit code with 32-bit operands): CPUID leaves 1, 0x40000000 and 0x40000001 are stored at
//! 0x100.., then `out 0x80,al; hlt`. The host reads the stored words after the I/O port exit.

use hypervkit_whv::{
    EXIT_IO_PORT, GuestMemory, Partition, RegisterValue, Run, hypervisor_present, reg,
};
use std::time::Duration;

const DS: u32 = 0x15;

fn leaf(code: u32, at: u16, program: &mut Vec<u8>) {
    program.extend([0x66, 0xB8]); // mov eax, imm32
    program.extend(code.to_le_bytes());
    program.extend([0x0F, 0xA2]); // cpuid
    program.extend([0x66, 0xA3]); // mov [moffs16], eax
    program.extend(at.to_le_bytes());
    program.extend([0x66, 0x89, 0x1E]); // mov [disp16], ebx
    program.extend((at + 4).to_le_bytes());
    program.extend([0x66, 0x89, 0x0E]); // mov [disp16], ecx
    program.extend((at + 8).to_le_bytes());
    program.extend([0x66, 0x89, 0x16]); // mov [disp16], edx
    program.extend((at + 12).to_le_bytes());
}

fn word(bytes: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap())
}

/// `WHvPartitionPropertyCodeSyntheticProcessorFeaturesBanks` (`WinHvPlatformDefs.h`); the buffer is
/// `WHV_SYNTHETIC_PROCESSOR_FEATURES_BANKS`: `BanksCount` u32 (1), reserved u32, then one u64 bank.
const SYNTHETIC_FEATURES_BANKS: u32 = 0x0000_100C;
/// Bits of `WHV_SYNTHETIC_PROCESSOR_FEATURES`: HypervisorPresent 0, Hv1 1, AccessHypercallRegs 7, AccessVpIndex 8.
/// (AccessSynicRegs, bit 4, is rejected by `WHvSetupPartition` with an invalid-parameter status; see the mask test.)
const FEATURES: u64 = (1 << 0) | (1 << 1) | (1 << 7) | (1 << 8);

#[test]
#[ignore = "creates a hypervisor partition and a virtual processor on the host; run on purpose"]
fn the_guest_reads_the_hyper_v_cpuid_leaves_on_a_default_partition() {
    read_leaves(None);
}

#[test]
#[ignore = "creates a hypervisor partition and a virtual processor on the host; run on purpose"]
fn the_guest_reads_the_hyper_v_cpuid_leaves_after_setting_synthetic_features() {
    read_leaves(Some(FEATURES));
}

fn read_leaves(features: Option<u64>) {
    assert_eq!(hypervisor_present(), Ok(true));
    let mut program = Vec::new();
    leaf(1, 0x100, &mut program);
    leaf(0x4000_0000, 0x110, &mut program);
    leaf(0x4000_0001, 0x120, &mut program);
    program.extend([0xB0, 0x01, 0xE6, 0x80, 0xF4]); // mov al,1; out 0x80,al; hlt
    let mut memory = GuestMemory::new(0x1000).expect("host memory");
    assert!(memory.write(0, &program));
    let partition = Partition::create().expect("create");
    partition.set_processor_count(1).expect("processor count");
    if let Some(bits) = features {
        let mut buffer = [0u8; 16];
        buffer[..4].copy_from_slice(&1u32.to_le_bytes());
        buffer[8..].copy_from_slice(&bits.to_le_bytes());
        let set = partition.set_property_raw(SYNTHETIC_FEATURES_BANKS, &buffer);
        eprintln!("set synthetic features {bits:#x}: {set:?}");
        if set.is_err() {
            return;
        }
    }
    let setup = partition.setup();
    eprintln!("setup after properties: {setup:?}");
    if setup.is_err() {
        return;
    }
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
    let outcome = partition.run_bounded(0, Duration::from_secs(3));
    eprintln!("run: {outcome:?}");
    let stored = memory.read(0x100, 0x30);
    partition.delete_vp(0).expect("delete vp");
    drop(partition);
    drop(memory);
    let Run::Exited(exit) = outcome.expect("run") else {
        panic!("timed out");
    };
    assert_eq!(exit.reason, EXIT_IO_PORT);
    let stored = stored.expect("read");
    eprintln!(
        "leaf 1:          eax={:#x} ebx={:#x} ecx={:#x} edx={:#x}",
        word(&stored, 0),
        word(&stored, 1),
        word(&stored, 2),
        word(&stored, 3)
    );
    eprintln!(
        "leaf 0x40000000: eax={:#x} ebx={:#x} ecx={:#x} edx={:#x}",
        word(&stored, 4),
        word(&stored, 5),
        word(&stored, 6),
        word(&stored, 7)
    );
    eprintln!(
        "leaf 0x40000001: eax={:#x} ebx={:#x} ecx={:#x} edx={:#x}",
        word(&stored, 8),
        word(&stored, 9),
        word(&stored, 10),
        word(&stored, 11)
    );
    eprintln!(
        "hypervisor-present bit (leaf 1 ecx bit 31): {}",
        word(&stored, 2) >> 31
    );
}

/// Which synthetic-feature masks `WHvSetupPartition` accepts, one empty partition per mask (no virtual processor).
#[test]
#[ignore = "creates hypervisor partitions on the host; run on purpose"]
fn which_synthetic_feature_masks_setup_accepts() {
    for bits in [
        0u64,
        1,
        1 | 2,
        1 | 2 | (1 << 7),
        1 | 2 | (1 << 8),
        1 | 2 | (1 << 4),
        1 | 2 | (1 << 4) | (1 << 7) | (1 << 8),
        1 | 2 | (1 << 7) | (1 << 8),
    ] {
        let partition = Partition::create().expect("create");
        partition.set_processor_count(1).expect("processor count");
        let mut buffer = [0u8; 16];
        buffer[..4].copy_from_slice(&1u32.to_le_bytes());
        buffer[8..].copy_from_slice(&bits.to_le_bytes());
        let set = partition.set_property_raw(SYNTHETIC_FEATURES_BANKS, &buffer);
        let setup = if set.is_ok() {
            Some(partition.setup())
        } else {
            None
        };
        eprintln!("mask {bits:#x}: set {set:?}, setup {setup:?}");
    }
}

/// `WHvPartitionPropertyCodeLocalApicEmulationMode` (`WinHvPlatformDefs.h`); the buffer is a `UINT32` enum:
/// 0 none, 1 xApic, 2 x2Apic.
const LOCAL_APIC_EMULATION_MODE: u32 = 0x0000_1005;

/// Does `WHvSetupPartition` accept the SynIC bit when the hypervisor emulates the local APIC, or with related bits?
#[test]
#[ignore = "creates hypervisor partitions on the host; run on purpose"]
fn does_setup_accept_synic_with_apic_emulation() {
    let base: u64 = 1 | 2 | (1 << 7) | (1 << 8);
    for apic in [0u32, 1, 2] {
        for extra in [
            0u64,
            1 << 4,
            (1 << 4) | (1 << 5),
            (1 << 4) | (1 << 6),
            (1 << 4) | (1 << 5) | (1 << 6),
            1 << 6,
        ] {
            let bits = base | extra;
            let partition = Partition::create().expect("create");
            partition.set_processor_count(1).expect("processor count");
            let apic_set =
                partition.set_property_raw(LOCAL_APIC_EMULATION_MODE, &apic.to_le_bytes());
            let mut buffer = [0u8; 16];
            buffer[..4].copy_from_slice(&1u32.to_le_bytes());
            buffer[8..].copy_from_slice(&bits.to_le_bytes());
            let set = partition.set_property_raw(SYNTHETIC_FEATURES_BANKS, &buffer);
            let setup = if set.is_ok() {
                Some(partition.setup())
            } else {
                None
            };
            eprintln!("apic {apic} ({apic_set:?}) mask {bits:#x}: set {set:?}, setup {setup:?}");
        }
    }
}

/// Steps the guest over the port write that ended `first`. A port exit leaves `Rip` on the `out`; without this a second run
/// repeats the same exit and the instructions after it never execute (the 2026-12-20 recordings that showed `rdmsr`
/// 0x40000022 as 0:0 never ran the `rdmsr`).
fn step_over_port_write(partition: &Partition, first: &Result<Run, hypervkit_whv::HResult>) {
    if let Ok(Run::Exited(exit)) = first {
        let next = RegisterValue::from_u64(exit.rip + u64::from(exit.instruction_length));
        partition
            .set_registers(0, &[(reg::RIP, next)])
            .expect("step over the port write");
    }
}

fn msr_read(msr: u32, at: u16, program: &mut Vec<u8>) {
    program.extend([0x66, 0xB9]); // mov ecx, imm32
    program.extend(msr.to_le_bytes());
    program.extend([0x0F, 0x32]); // rdmsr
    program.extend([0x66, 0xA3]); // mov [moffs16], eax
    program.extend(at.to_le_bytes());
    program.extend([0x66, 0x89, 0x16]); // mov [disp16], edx
    program.extend((at + 4).to_le_bytes());
}

/// With xApic emulation and the SynIC bits accepted, what does the guest see: the privilege leaf and the SynIC MSRs.
///
/// Indices are from `hypervkit-hv` (TLFS 6.0b): VP_INDEX 0x40000002, SCONTROL 0x40000080, SVERSION 0x40000081.
#[test]
#[ignore = "creates a hypervisor partition and a virtual processor on the host; run on purpose"]
fn the_guest_reads_the_synic_msrs_with_apic_emulation() {
    let mut program = Vec::new();
    leaf(0x4000_0003, 0x100, &mut program);
    msr_read(0x4000_0002, 0x110, &mut program);
    msr_read(0x4000_0081, 0x118, &mut program);
    program.extend([0x66, 0xB9]); // mov ecx, SCONTROL
    program.extend(0x4000_0080u32.to_le_bytes());
    program.extend([0x66, 0xB8, 1, 0, 0, 0]); // mov eax, 1
    program.extend([0x66, 0xBA, 0, 0, 0, 0]); // mov edx, 0
    program.extend([0x0F, 0x30]); // wrmsr
    msr_read(0x4000_0080, 0x120, &mut program);
    program.extend([0xB0, 0x01, 0xE6, 0x80, 0xF4]);
    let mut memory = GuestMemory::new(0x1000).expect("host memory");
    assert!(memory.write(0, &program));
    let partition = Partition::create().expect("create");
    partition.set_processor_count(1).expect("processor count");
    partition
        .set_property_raw(LOCAL_APIC_EMULATION_MODE, &1u32.to_le_bytes())
        .expect("apic mode");
    let mut buffer = [0u8; 16];
    buffer[..4].copy_from_slice(&1u32.to_le_bytes());
    buffer[8..].copy_from_slice(&(FEATURES | (1 << 4) | (1 << 5) | (1 << 6)).to_le_bytes());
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
    let outcome = partition.run_bounded(0, Duration::from_secs(3));
    eprintln!("run: {outcome:?}");
    let stored = memory.read(0x100, 0x30);
    partition.delete_vp(0).expect("delete vp");
    drop(partition);
    drop(memory);
    let stored = stored.expect("read");
    eprintln!(
        "leaf 0x40000003: eax={:#x} ebx={:#x} ecx={:#x} edx={:#x}",
        word(&stored, 0),
        word(&stored, 1),
        word(&stored, 2),
        word(&stored, 3)
    );
    eprintln!("VP_INDEX: {:#x}:{:#x}", word(&stored, 5), word(&stored, 4));
    eprintln!("SVERSION: {:#x}:{:#x}", word(&stored, 7), word(&stored, 6));
    eprintln!(
        "SCONTROL after write 1: {:#x}:{:#x}",
        word(&stored, 9),
        word(&stored, 8)
    );
}

/// The mask the monitor uses today (`hypervkit-monitor`, `clock_mask::DEFAULT_MASK`, 0x0040_05ff) plus the two Windows clock
/// opt-ins: bit 9 (`AccessPartitionReferenceTsc`) and bit 11 (`AccessFrequencyRegs`).
const WINDOWS_CLOCK_MASK: u64 = 0x0040_05ff | (1 << 9) | (1 << 11);

/// Would record leaves 0x40000003 to 0x40000006 (EAX, EBX, ECX, EDX) and `rdmsr 0x40000022` under the Windows clock mask.
///
/// **Never run.** Predictions from the ntoskrnl decompile (`docs/ghidra-ntoskrnl-hv-findings.md` K20 to K22), unconfirmed:
/// leaf 3 EDX bit 8 appears (the Windows kernel reads the frequency MSRs only if it is set) and EAX bit 9 is set, and
/// `rdmsr 0x40000022` returns a non-zero value. The test prints; it asserts nothing about the predictions. The MSR read
/// is last, so a fault there cannot lose the leaf values already stored. Paste the printed values into
/// `docs/enlightenment-matrix.md` rows C05, C06, C14, C16, C21 to C23, M08.
#[test]
#[ignore = "needs a partition: owner approval"]
fn the_windows_mask_leaf_values_are_recorded() {
    let mut program = Vec::new();
    for (at, code) in (0x100u16..).step_by(0x10).zip(0x4000_0003u32..=0x4000_0006) {
        leaf(code, at, &mut program);
    }
    program.extend([0xB0, 0x01, 0xE6, 0x80]); // mov al,1; out 0x80,al: the leaves are stored
    msr_read(0x4000_0022, 0x140, &mut program);
    program.extend([0xB0, 0x02, 0xE6, 0x80, 0xF4]); // mov al,2; out 0x80,al; hlt
    let mut memory = GuestMemory::new(0x1000).expect("host memory");
    assert!(memory.write(0, &program));
    let partition = Partition::create().expect("create");
    partition.set_processor_count(1).expect("processor count");
    partition
        .set_property_raw(LOCAL_APIC_EMULATION_MODE, &1u32.to_le_bytes())
        .expect("apic mode");
    let mut buffer = [0u8; 16];
    buffer[..4].copy_from_slice(&1u32.to_le_bytes());
    buffer[8..].copy_from_slice(&WINDOWS_CLOCK_MASK.to_le_bytes());
    let set = partition.set_property_raw(SYNTHETIC_FEATURES_BANKS, &buffer);
    eprintln!("set synthetic features {WINDOWS_CLOCK_MASK:#x}: {set:?}");
    set.expect("features");
    let setup = partition.setup();
    eprintln!("setup: {setup:?}");
    setup.expect("setup");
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
    // The first port exit says the leaves are stored; the second, if the MSR read did not fault, that it was read.
    let first = partition.run_bounded(0, Duration::from_secs(3));
    eprintln!("first run: {first:?}");
    let leaves = memory.read(0x100, 0x40).expect("read leaves");
    step_over_port_write(&partition, &first);
    let second = partition.run_bounded(0, Duration::from_secs(3));
    eprintln!("second run: {second:?}");
    let msr = memory.read(0x140, 8);
    partition.delete_vp(0).expect("delete vp");
    drop(partition);
    drop(memory);
    for (i, code) in [0x4000_0003u32, 0x4000_0004, 0x4000_0005, 0x4000_0006]
        .into_iter()
        .enumerate()
    {
        let at = i * 4;
        eprintln!(
            "leaf {code:#x}: eax={:#x} ebx={:#x} ecx={:#x} edx={:#x}",
            word(&leaves, at),
            word(&leaves, at + 1),
            word(&leaves, at + 2),
            word(&leaves, at + 3)
        );
    }
    eprintln!(
        "prediction, leaf 3 EDX bit 8 set: {}; EAX bit 9 set: {}",
        (word(&leaves, 3) >> 8) & 1,
        (word(&leaves, 0) >> 9) & 1
    );
    if let Some(msr) = msr {
        eprintln!(
            "rdmsr 0x40000022: {:#x}:{:#x} (prediction: non-zero)",
            word(&msr, 1),
            word(&msr, 0)
        );
    }
}

/// The sibling of `the_windows_mask_leaf_values_are_recorded` with the two frequency properties set before setup:
/// `ProcessorClockFrequency` (0x1007) and `InterruptClockFrequency` (0x1008), from the host's own capability values
/// (`WHvCapabilityCodeProcessorClockFrequency` 0x1004 and `InterruptClockFrequency` 0x1005). Records leaves 0x40000003 to
/// 0x40000006 and `rdmsr` 0x40000022 and 0x40000023. A property the platform rejects is printed with its `HRESULT`, verbatim,
/// and the run goes on without it. The test prints; it asserts nothing about what WHP serves.
#[test]
#[ignore = "needs a partition: owner approval"]
fn the_windows_mask_with_frequency_properties_is_recorded() {
    use hypervkit_whv::Capabilities;
    let host = (
        Capabilities::processor_clock_frequency(),
        Capabilities::interrupt_clock_frequency(),
    );
    eprintln!("host capability ProcessorClockFrequency: {:?}", host.0);
    eprintln!("host capability InterruptClockFrequency: {:?}", host.1);
    // Case 1: the host's own values; case 2: values that cannot be the host's, so a MSR that echoes them is told from one
    // that serves something else.
    for (label, tsc, apic) in [
        ("host values", host.0, host.1),
        (
            "explicit 3 GHz and 1 GHz",
            Ok(3_000_000_000),
            Ok(1_000_000_000),
        ),
    ] {
        eprintln!("== case: {label}");
        frequency_case(tsc, apic);
    }
}

fn frequency_case(
    tsc: Result<u64, hypervkit_whv::HResult>,
    apic: Result<u64, hypervkit_whv::HResult>,
) {
    let mut program = Vec::new();
    for (at, code) in (0x100u16..).step_by(0x10).zip(0x4000_0003u32..=0x4000_0006) {
        leaf(code, at, &mut program);
    }
    program.extend([0xB0, 0x01, 0xE6, 0x80]); // mov al,1; out 0x80,al: the leaves are stored
    msr_read(0x4000_0022, 0x140, &mut program);
    msr_read(0x4000_0023, 0x148, &mut program);
    program.extend([0xB0, 0x02, 0xE6, 0x80, 0xF4]); // mov al,2; out 0x80,al; hlt
    let mut memory = GuestMemory::new(0x1000).expect("host memory");
    assert!(memory.write(0, &program));
    let partition = Partition::create().expect("create");
    partition.set_processor_count(1).expect("processor count");
    partition
        .set_property_raw(LOCAL_APIC_EMULATION_MODE, &1u32.to_le_bytes())
        .expect("apic mode");
    let mut buffer = [0u8; 16];
    buffer[..4].copy_from_slice(&1u32.to_le_bytes());
    buffer[8..].copy_from_slice(&WINDOWS_CLOCK_MASK.to_le_bytes());
    partition
        .set_property_raw(SYNTHETIC_FEATURES_BANKS, &buffer)
        .expect("features");
    if let Ok(hz) = tsc {
        let set = partition.set_processor_clock_frequency(hz);
        eprintln!("set ProcessorClockFrequency {hz}: {set:?}");
    }
    if let Ok(hz) = apic {
        let set = partition.set_interrupt_clock_frequency(hz);
        eprintln!("set InterruptClockFrequency {hz}: {set:?}");
    }
    let setup = partition.setup();
    eprintln!("setup: {setup:?}");
    setup.expect("setup");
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
    let leaves = memory.read(0x100, 0x40).expect("read leaves");
    step_over_port_write(&partition, &first);
    let second = partition.run_bounded(0, Duration::from_secs(3));
    eprintln!("second run: {second:?}");
    let msrs = memory.read(0x140, 0x10);
    partition.delete_vp(0).expect("delete vp");
    drop(partition);
    drop(memory);
    for (i, code) in [0x4000_0003u32, 0x4000_0004, 0x4000_0005, 0x4000_0006]
        .into_iter()
        .enumerate()
    {
        let at = i * 4;
        eprintln!(
            "leaf {code:#x}: eax={:#x} ebx={:#x} ecx={:#x} edx={:#x}",
            word(&leaves, at),
            word(&leaves, at + 1),
            word(&leaves, at + 2),
            word(&leaves, at + 3)
        );
    }
    eprintln!(
        "leaf 3 EDX bit 8 set: {}; EAX bit 9 set: {}",
        (word(&leaves, 3) >> 8) & 1,
        (word(&leaves, 0) >> 9) & 1
    );
    if let Some(msrs) = msrs {
        eprintln!(
            "rdmsr 0x40000022: {:#x}:{:#x}",
            word(&msrs, 1),
            word(&msrs, 0)
        );
        eprintln!(
            "rdmsr 0x40000023: {:#x}:{:#x}",
            word(&msrs, 3),
            word(&msrs, 2)
        );
    }
}

/// `WHvPartitionPropertyCodeExtendedVmExits` (`WinHvPlatformDefs.h:2205`); bit 1 is `X64MsrExit` (:1489).
const EXTENDED_VM_EXITS: u32 = 0x0000_0001;
/// The marker values a recorded run hands back for a `rdmsr` exit, so a completed read is told from the platform's own zero.
const SENTINEL_TSC: u64 = 0x1111_2222_3333_4444;
const SENTINEL_APIC: u64 = 0x5555_6666_7777_8888;

/// How an exit case asks for the MSR accesses to come back.
#[derive(Clone, Copy, Debug)]
enum MsrLever {
    /// `WHvPartitionPropertyCodeMsrActionList`: 0x40000022 and 0x40000023, read and write `WHvMsrActionExit`.
    ActionList,
    /// `WHvPartitionPropertyCodeX64MsrExitBitmap` bit 0 (`UnhandledMsrs`) alone.
    UnhandledBitmap,
    /// Both of the above.
    Both,
}

/// Runs the frequency program once with the MSR exit lever `lever` (and the frequency properties when `properties`), answers
/// every MSR exit with the sentinel values, and prints what was seen. Asserts nothing about the platform.
#[allow(clippy::too_many_lines)]
fn msr_exit_case(label: &str, lever: MsrLever, properties: bool, apic_mode: u32) {
    use hypervkit_whv::{
        Capabilities, EXIT_MSR_ACCESS, MsrAction, MsrActionEntry, REG_PENDING_EVENT,
        pending_gp_fault,
    };
    eprintln!("== case: {label} ({lever:?}, properties {properties}, apic mode {apic_mode})");
    let mut program = Vec::new();
    for (at, code) in (0x100u16..).step_by(0x10).zip(0x4000_0003u32..=0x4000_0006) {
        leaf(code, at, &mut program);
    }
    program.extend([0xB0, 0x01, 0xE6, 0x80]); // out 0x80,al (1): the leaves are stored
    msr_read(0x4000_0022, 0x140, &mut program);
    msr_read(0x4000_0023, 0x148, &mut program);
    program.extend([0x66, 0xB9]); // mov ecx, 0x40000022
    program.extend(0x4000_0022u32.to_le_bytes());
    program.extend([0x66, 0xB8, 1, 0, 0, 0]); // mov eax, 1
    program.extend([0x66, 0xBA, 0, 0, 0, 0]); // mov edx, 0
    program.extend([0x0F, 0x30]); // wrmsr (a write of 0x40000022)
    program.extend([0xB0, 0x02, 0xE6, 0x80, 0xF4]); // out 0x80,al (2); hlt
    let mut memory = GuestMemory::new(0x1000).expect("host memory");
    // The program is at 0x400 so that the real-mode interrupt table (0x0 to 0x3ff) is free: vector 13 (`#GP`) points at
    // 0x200, `mov al,3; out 0x80,al; hlt`, so a faulting `wrmsr` shows as a port write of 3.
    assert!(memory.write(0x400, &program));
    assert!(memory.write(0x34, &[0x00, 0x02, 0x00, 0x00]));
    assert!(memory.write(0x200, &[0xB0, 0x03, 0xE6, 0x80, 0xF4]));
    let partition = Partition::create().expect("create");
    partition.set_processor_count(1).expect("processor count");
    if apic_mode != 0 {
        partition
            .set_property_raw(LOCAL_APIC_EMULATION_MODE, &apic_mode.to_le_bytes())
            .expect("apic mode");
    }
    let mut buffer = [0u8; 16];
    buffer[..4].copy_from_slice(&1u32.to_le_bytes());
    buffer[8..].copy_from_slice(&WINDOWS_CLOCK_MASK.to_le_bytes());
    partition
        .set_property_raw(SYNTHETIC_FEATURES_BANKS, &buffer)
        .expect("features");
    if properties {
        let tsc = Capabilities::processor_clock_frequency();
        let apic = Capabilities::interrupt_clock_frequency();
        eprintln!("host capabilities: processor {tsc:?}, interrupt {apic:?}");
        if let Ok(hz) = tsc {
            eprintln!(
                "set ProcessorClockFrequency {hz}: {:?}",
                partition.set_processor_clock_frequency(hz)
            );
        }
        if let Ok(hz) = apic {
            eprintln!(
                "set InterruptClockFrequency {hz}: {:?}",
                partition.set_interrupt_clock_frequency(hz)
            );
        }
    }
    // X64MsrExit (bit 1) of ExtendedVmExits must be set for either lever.
    let exits = partition.set_property_raw(EXTENDED_VM_EXITS, &(1u64 << 1).to_le_bytes());
    eprintln!("set ExtendedVmExits X64MsrExit: {exits:?}");
    if matches!(lever, MsrLever::ActionList | MsrLever::Both) {
        let entries: Vec<_> = [0x4000_0022u32, 0x4000_0023]
            .into_iter()
            .map(|index| MsrActionEntry {
                index,
                read: MsrAction::Exit,
                write: MsrAction::Exit,
            })
            .collect();
        eprintln!(
            "set MsrActionList: {:?}",
            partition.set_msr_action_list(&entries)
        );
    }
    if matches!(lever, MsrLever::UnhandledBitmap | MsrLever::Both) {
        eprintln!(
            "set X64MsrExitBitmap UnhandledMsrs: {:?}",
            partition.exit_on_unhandled_msrs()
        );
    }
    let setup = partition.setup();
    eprintln!("setup: {setup:?}");
    if setup.is_err() {
        return;
    }
    partition.map_gpa(&mut memory, 0).expect("map gpa");
    partition.create_vp(0).expect("create vp");
    partition
        .set_registers(
            0,
            &[
                (reg::RAX, RegisterValue::from_u64(0)),
                (reg::RIP, RegisterValue::from_u64(0x400)),
                (reg::RSP, RegisterValue::from_u64(0x800)),
                (reg::RFLAGS, RegisterValue::from_u64(2)),
                (reg::CS, RegisterValue::segment(0, 0xffff, 0, 0x9b)),
                (DS, RegisterValue::segment(0, 0xffff, 0, 0x93)),
            ],
        )
        .expect("registers");
    let mut msr_exits = 0u32;
    for step in 0..6 {
        let outcome = partition.run_bounded(0, Duration::from_secs(3));
        let Ok(Run::Exited(exit)) = outcome else {
            eprintln!("run {step}: {outcome:?}");
            break;
        };
        if exit.reason == EXIT_MSR_ACCESS {
            msr_exits += 1;
            let access = exit.msr_access().expect("msr context");
            eprintln!(
                "run {step}: MSR EXIT msr={:#x} write={} rax={:#x} rdx={:#x} rip={:#x} len={}",
                access.msr, access.write, access.rax, access.rdx, exit.rip, exit.instruction_length
            );
            let next = RegisterValue::from_u64(exit.rip + u64::from(exit.instruction_length));
            let done = if access.write {
                partition.set_registers(0, &[(reg::RIP, next)])
            } else if access.msr == 0x4000_0022 || access.msr == 0x4000_0023 {
                let value = if access.msr == 0x4000_0022 {
                    SENTINEL_TSC
                } else {
                    SENTINEL_APIC
                };
                partition.set_registers(
                    0,
                    &[
                        (reg::RAX, RegisterValue::from_u64(value & 0xffff_ffff)),
                        (reg::RDX, RegisterValue::from_u64(value >> 32)),
                        (reg::RIP, next),
                    ],
                )
            } else {
                partition.set_registers(0, &[(REG_PENDING_EVENT, pending_gp_fault())])
            };
            eprintln!("answered: {done:?}");
            continue;
        }
        eprintln!(
            "run {step}: exit reason {:#x} port {:#x} rax {:#x} rip {:#x} len {}",
            exit.reason, exit.port, exit.rax, exit.rip, exit.instruction_length
        );
        if exit.reason != hypervkit_whv::EXIT_IO_PORT {
            eprintln!("    full exit: {exit:x?}");
        }
        if exit.reason == hypervkit_whv::EXIT_HALT {
            break;
        }
        if exit.reason == hypervkit_whv::EXIT_IO_PORT {
            // A port exit leaves Rip on the `out`: step over it, or the next run repeats it forever.
            let next = RegisterValue::from_u64(exit.rip + u64::from(exit.instruction_length));
            eprintln!(
                "stepped over the port write: {:?}",
                partition.set_registers(0, &[(reg::RIP, next)])
            );
        }
    }
    let leaves = memory.read(0x100, 0x40).expect("read leaves");
    let msrs = memory.read(0x140, 0x10).expect("read msr results");
    partition.delete_vp(0).expect("delete vp");
    drop(partition);
    drop(memory);
    eprintln!(
        "leaf 3: eax={:#x} edx={:#x} (EDX bit 8 {}, EAX bit 9 {})",
        word(&leaves, 0),
        word(&leaves, 3),
        (word(&leaves, 3) >> 8) & 1,
        (word(&leaves, 0) >> 9) & 1
    );
    eprintln!(
        "rdmsr 0x40000022 stored: {:#x}:{:#x}; rdmsr 0x40000023 stored: {:#x}:{:#x}",
        word(&msrs, 1),
        word(&msrs, 0),
        word(&msrs, 3),
        word(&msrs, 2)
    );
    eprintln!("MSR exits seen: {msr_exits}");
}

/// Attempt 1 and 2 of the MSR-exit recording: do `rdmsr` and `wrmsr` of 0x40000022 and 0x40000023 come back as MSR exits when
/// the action list names them, and when only the `UnhandledMsrs` bit is set? Answers every exit with sentinel values, so a
/// completed read shows in the stored registers. Prints; asserts nothing about the platform.
#[test]
#[ignore = "needs a partition: owner approval"]
fn the_frequency_msrs_with_an_msr_exit_are_recorded() {
    msr_exit_case("action list", MsrLever::ActionList, false, 1);
    msr_exit_case("unhandled bitmap", MsrLever::UnhandledBitmap, false, 1);
}

/// Attempt 3: the same with the frequency properties set, both levers at once, and with no APIC emulation.
#[test]
#[ignore = "needs a partition: owner approval"]
fn the_frequency_msrs_with_an_msr_exit_and_properties_are_recorded() {
    msr_exit_case("both levers with properties", MsrLever::Both, true, 1);
    msr_exit_case(
        "action list, no apic emulation",
        MsrLever::ActionList,
        true,
        0,
    );
}
