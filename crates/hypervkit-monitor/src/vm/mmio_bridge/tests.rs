use super::*;
use hypervkit_whv::SegmentInfo;

/// `CS.Long`, `CS.Default`, `CR0.PE` and `EFER.LMA` for the three code sizes.
fn flavor(mode: CodeMode) -> (u16, u16) {
    match mode {
        // execution_state: Cr0Pe is bit 2, EferLma bit 4.
        CodeMode::Bits64 => (ATTR_LONG, 0x14),
        CodeMode::Bits32 => (ATTR_DEFAULT, 0x04),
        CodeMode::Bits16 => (0, 0x00),
    }
}

fn access(bytes: &[u8], kind: AccessType, gpa: u64, mode: CodeMode) -> MemoryAccess {
    let (attributes, execution_state) = flavor(mode);
    let mut instruction_bytes = [0u8; 16];
    instruction_bytes[..bytes.len()].copy_from_slice(bytes);
    MemoryAccess {
        gpa,
        gva: 0,
        access_type: kind,
        gpa_unmapped: true,
        gva_valid: false,
        instruction_byte_count: u8::try_from(bytes.len()).unwrap(),
        instruction_bytes,
        cs: SegmentInfo {
            base: 0,
            limit: 0xffff_ffff,
            selector: 8,
            attributes,
        },
        execution_state,
    }
}

#[derive(Default)]
struct Fake {
    /// The value every load returns.
    load_value: u64,
    loads: Vec<(u64, usize)>,
    stores: Vec<(u64, usize, u64)>,
    refuse: bool,
}

impl MmioDevice for Fake {
    fn load(&mut self, gpa: u64, size: usize) -> Option<u64> {
        self.loads.push((gpa, size));
        (!self.refuse).then_some(self.load_value)
    }
    fn store(&mut self, gpa: u64, size: usize, value: u64) -> bool {
        self.stores.push((gpa, size, value));
        !self.refuse
    }
}

fn regs() -> [u64; 16] {
    let mut r = [0u64; 16];
    for (i, v) in r.iter_mut().enumerate() {
        *v = 0x1000_0000_0000_0000 | (i as u64) << 8 | 0x80 | i as u64;
    }
    r[0] = 0xffff_ffff_ffff_ffff;
    r
}

#[test]
fn a_32_bit_dword_store_to_the_ioapic_window() {
    // mov [0xfec00010], eax in 32-bit code.
    let a = access(
        &[0xa3, 0x10, 0x00, 0xc0, 0xfe],
        AccessType::Write,
        0xfec0_0010,
        CodeMode::Bits32,
    );
    let mut dev = Fake::default();
    let done = emulate(&a, 0x1000, &regs(), &mut dev).unwrap();
    assert_eq!(dev.stores, vec![(0xfec0_0010, 4, 0xffff_ffff)]);
    assert_eq!(
        done,
        Completion {
            register: None,
            next_rip: 0x1005
        }
    );
}

#[test]
fn a_32_bit_sign_extending_byte_load_writes_the_whole_register() {
    // movsx ecx, byte [esi] reading 0x80 from a LAPIC-like window.
    let a = access(
        &[0x0f, 0xbe, 0x0e],
        AccessType::Read,
        0xfee0_0020,
        CodeMode::Bits32,
    );
    let mut dev = Fake {
        load_value: 0x80,
        ..Fake::default()
    };
    let done = emulate(&a, 0x2000, &regs(), &mut dev).unwrap();
    assert_eq!(dev.loads, vec![(0xfee0_0020, 1)]);
    assert_eq!(done.register, Some((1, 0xffff_ff80)));
    assert_eq!(done.next_rip, 0x2003);
}

#[test]
fn a_high_byte_load_keeps_the_rest_of_the_register() {
    // mov ah, [edi]
    let a = access(
        &[0x8a, 0x27],
        AccessType::Read,
        0xfed0_0000,
        CodeMode::Bits32,
    );
    let mut dev = Fake {
        load_value: 0xab,
        ..Fake::default()
    };
    let r = regs();
    let done = emulate(&a, 0, &r, &mut dev).unwrap();
    assert_eq!(done.register, Some((0, 0xffff_ffff_ffff_abff)));
}

#[test]
fn sixteen_bit_code_wraps_the_instruction_pointer_at_64k() {
    // mov ax, [bx] at ip 0xffff.
    let a = access(&[0x8b, 0x07], AccessType::Read, 0xa0000, CodeMode::Bits16);
    let mut dev = Fake {
        load_value: 0x1234_5678,
        ..Fake::default()
    };
    let done = emulate(&a, 0xffff, &regs(), &mut dev).unwrap();
    assert_eq!(dev.loads, vec![(0xa0000, 2)]);
    assert_eq!(done.next_rip, 1);
    // 16-bit destination keeps the upper bits of the old value.
    assert_eq!(done.register, Some((0, 0xffff_ffff_ffff_5678)));
}

#[test]
fn thirty_two_bit_code_wraps_at_4g_and_long_mode_does_not() {
    let bytes = [0x8b, 0x07];
    let mut dev = Fake::default();
    let a32 = access(&bytes, AccessType::Read, 0x1000, CodeMode::Bits32);
    assert_eq!(
        emulate(&a32, 0xffff_ffff, &regs(), &mut dev)
            .unwrap()
            .next_rip,
        1
    );
    let a64 = access(&bytes, AccessType::Read, 0x1000, CodeMode::Bits64);
    assert_eq!(
        emulate(&a64, 0xffff_ffff, &regs(), &mut dev)
            .unwrap()
            .next_rip,
        0x1_0000_0001
    );
}

#[test]
fn a_64_bit_immediate_store_and_a_movsxd_load() {
    let mut dev = Fake::default();
    let w = access(
        &[0x48, 0xc7, 0x05, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff],
        AccessType::Write,
        0x9000,
        CodeMode::Bits64,
    );
    emulate(&w, 0x10, &regs(), &mut dev).unwrap();
    assert_eq!(dev.stores, vec![(0x9000, 8, u64::MAX)]);
    let r = access(
        &[0x48, 0x63, 0x0f],
        AccessType::Read,
        0x9008,
        CodeMode::Bits64,
    );
    dev.load_value = 0x8000_0000;
    let done = emulate(&r, 0x10, &regs(), &mut dev).unwrap();
    assert_eq!(done.register, Some((1, 0xffff_ffff_8000_0000)));
}

#[test]
fn the_mode_comes_from_cs_and_the_execution_state() {
    let bytes = [0x8b, 0x07];
    for mode in [CodeMode::Bits16, CodeMode::Bits32, CodeMode::Bits64] {
        assert_eq!(code_mode(&access(&bytes, AccessType::Read, 0, mode)), mode);
    }
    // Compatibility mode: EFER.LMA set, CS.L clear, CS.D set is 32-bit code.
    let mut compat = access(&bytes, AccessType::Read, 0, CodeMode::Bits32);
    compat.execution_state = 0x14;
    assert_eq!(code_mode(&compat), CodeMode::Bits32);
    // CS.L without EFER.LMA is not 64-bit code.
    let mut odd = access(&bytes, AccessType::Read, 0, CodeMode::Bits64);
    odd.execution_state = 0x04;
    assert_ne!(code_mode(&odd), CodeMode::Bits64);
    // Protected mode off: 16-bit whatever CS.D says.
    let mut real = access(&bytes, AccessType::Read, 0, CodeMode::Bits32);
    real.execution_state = 0;
    assert_eq!(code_mode(&real), CodeMode::Bits16);
}

#[test]
fn the_same_bytes_decode_differently_by_mode() {
    // 48 8b 07 is mov rax,[rdi] in 64-bit code and dec eax + ... in 32-bit code (refused).
    let bytes = [0x48, 0x8b, 0x07];
    let mut dev = Fake::default();
    assert!(
        emulate(
            &access(&bytes, AccessType::Read, 0, CodeMode::Bits64),
            0,
            &regs(),
            &mut dev
        )
        .is_ok()
    );
    assert_eq!(
        emulate(
            &access(&bytes, AccessType::Read, 0, CodeMode::Bits32),
            0,
            &regs(),
            &mut dev
        ),
        Err(BridgeError::Refused(Refusal::Opcode(0x48)))
    );
}

#[test]
fn refusals_touch_nothing() {
    let mut dev = Fake::default();
    let r = regs();
    let none = access(&[], AccessType::Read, 0, CodeMode::Bits32);
    assert_eq!(
        emulate(&none, 0, &r, &mut dev),
        Err(BridgeError::NoInstructionBytes)
    );
    let exec = access(&[0x8b, 0x07], AccessType::Execute, 0, CodeMode::Bits32);
    assert_eq!(
        emulate(&exec, 0, &r, &mut dev),
        Err(BridgeError::NotReadOrWrite)
    );
    let unknown = access(&[0x8b, 0x07], AccessType::Unknown(3), 0, CodeMode::Bits32);
    assert_eq!(
        emulate(&unknown, 0, &r, &mut dev),
        Err(BridgeError::NotReadOrWrite)
    );
    let mut big = access(&[0x8b, 0x07], AccessType::Read, 0, CodeMode::Bits32);
    big.instruction_byte_count = 17;
    assert_eq!(
        emulate(&big, 0, &r, &mut dev),
        Err(BridgeError::CountOutOfRange(17))
    );
    let rep = access(&[0xf3, 0xa5], AccessType::Write, 0, CodeMode::Bits32);
    assert_eq!(
        emulate(&rep, 0, &r, &mut dev),
        Err(BridgeError::Refused(Refusal::StringOperation(0xa5)))
    );
    let reg = access(&[0x89, 0xc0], AccessType::Write, 0, CodeMode::Bits32);
    assert_eq!(
        emulate(&reg, 0, &r, &mut dev),
        Err(BridgeError::Refused(Refusal::RegisterOperand))
    );
    assert!(dev.loads.is_empty() && dev.stores.is_empty());
}

#[test]
fn a_load_instruction_on_a_write_exit_is_a_mismatch_and_a_declined_access_is_reported() {
    let mut dev = Fake::default();
    let r = regs();
    let wrong = access(&[0x8b, 0x07], AccessType::Write, 0x10, CodeMode::Bits32);
    assert_eq!(
        emulate(&wrong, 0, &r, &mut dev),
        Err(BridgeError::DirectionMismatch)
    );
    let wrong = access(&[0x89, 0x07], AccessType::Read, 0x10, CodeMode::Bits32);
    assert_eq!(
        emulate(&wrong, 0, &r, &mut dev),
        Err(BridgeError::DirectionMismatch)
    );
    assert!(dev.loads.is_empty() && dev.stores.is_empty());
    dev.refuse = true;
    let load = access(&[0x8b, 0x07], AccessType::Read, 0x10, CodeMode::Bits32);
    assert_eq!(
        emulate(&load, 0, &r, &mut dev),
        Err(BridgeError::NoDeviceForLoad { gpa: 0x10, size: 4 })
    );
    let store = access(
        &[0x66, 0x89, 0x07],
        AccessType::Write,
        0x10,
        CodeMode::Bits32,
    );
    assert_eq!(
        emulate(&store, 0, &r, &mut dev),
        Err(BridgeError::NoDeviceForStore { gpa: 0x10, size: 2 })
    );
}

#[test]
fn instruction_bytes_beyond_the_instruction_are_ignored() {
    // The exit hands over up to 16 bytes; the 3 after the instruction are the next one.
    let a = access(
        &[0x8b, 0x07, 0x8b, 0x07, 0x90],
        AccessType::Read,
        0x10,
        CodeMode::Bits32,
    );
    let mut dev = Fake::default();
    assert_eq!(
        emulate(&a, 0x100, &regs(), &mut dev).unwrap().next_rip,
        0x102
    );
}
