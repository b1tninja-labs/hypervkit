use super::*;
use crate::{EXIT_IO_PORT, ExitContext};

/// A 12-word union with every field distinct, laid out as the header says.
fn golden() -> [u64; IO_CONTEXT_WORDS] {
    let mut bytes = [0u8; 96];
    bytes[0] = 3; // InstructionByteCount
    bytes[1..4].copy_from_slice(&[0xee; 3]); // Reserved, must not leak anywhere
    bytes[4..7].copy_from_slice(&[0x67, 0xf3, 0x6d]); // InstructionBytes[0..3]: addr32, rep, insd
    // AccessInfo at +20: IsWrite 0, AccessSize 4 (bits 1-3), StringOp, RepPrefix.
    let info: u32 = (4 << 1) | (1 << 4) | (1 << 5);
    bytes[20..24].copy_from_slice(&info.to_le_bytes());
    bytes[24..26].copy_from_slice(&0x01f0u16.to_le_bytes()); // PortNumber
    bytes[26..32].copy_from_slice(&[0xdd; 6]); // Reserved2
    bytes[32..40].copy_from_slice(&0x1111_1111_1111_1111u64.to_le_bytes()); // Rax
    bytes[40..48].copy_from_slice(&0x0000_0000_0000_0100u64.to_le_bytes()); // Rcx
    bytes[48..56].copy_from_slice(&0x2222_2222_2222_2222u64.to_le_bytes()); // Rsi
    bytes[56..64].copy_from_slice(&0x0000_0000_0010_0000u64.to_le_bytes()); // Rdi
    // Ds: base, limit, selector, attributes.
    bytes[64..72].copy_from_slice(&0xaaaa_0000u64.to_le_bytes());
    bytes[72..76].copy_from_slice(&0xffffu32.to_le_bytes());
    bytes[76..78].copy_from_slice(&0x18u16.to_le_bytes());
    bytes[78..80].copy_from_slice(&0xc093u16.to_le_bytes());
    // Es.
    bytes[80..88].copy_from_slice(&0xbbbb_0000u64.to_le_bytes());
    bytes[88..92].copy_from_slice(&0xeeeeu32.to_le_bytes());
    bytes[92..94].copy_from_slice(&0x20u16.to_le_bytes());
    bytes[94..96].copy_from_slice(&0x4093u16.to_le_bytes());
    core::array::from_fn(|i| u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap()))
}

#[test]
fn decodes_every_field_at_its_offset() {
    let c = IoPortContext::decode(&golden()).expect("12 words");
    assert_eq!(c.instruction_byte_count, 3);
    assert_eq!(&c.instruction_bytes[..3], &[0x67, 0xf3, 0x6d]);
    assert_eq!(c.instruction(), &[0x67, 0xf3, 0x6d]);
    assert!(!c.is_write);
    assert_eq!(c.access_size, 4);
    assert_eq!(c.size_bytes(), Some(4));
    assert!(c.string_op);
    assert!(c.rep_prefix);
    assert_eq!(c.port, 0x01f0);
    assert_eq!(c.rax, 0x1111_1111_1111_1111);
    assert_eq!(c.rcx, 0x100);
    assert_eq!(c.rsi, 0x2222_2222_2222_2222);
    assert_eq!(c.rdi, 0x10_0000);
    assert_eq!(
        c.ds,
        SegmentInfo {
            base: 0xaaaa_0000,
            limit: 0xffff,
            selector: 0x18,
            attributes: 0xc093
        }
    );
    assert_eq!(
        c.es,
        SegmentInfo {
            base: 0xbbbb_0000,
            limit: 0xeeee,
            selector: 0x20,
            attributes: 0x4093
        }
    );
    // The union alone carries no VP context.
    assert_eq!((c.execution_state, c.cs), (0, EMPTY_SEGMENT));
}

#[test]
fn each_access_info_bit_is_read_alone() {
    let with_info = |info: u32| {
        let mut w = golden();
        w[2] = u64::from(info) << 32 | (w[2] & 0xffff_ffff);
        IoPortContext::decode(&w).unwrap()
    };
    let c = with_info(1);
    assert!(c.is_write && !c.string_op && !c.rep_prefix && c.access_size == 0);
    let c = with_info(1 << 4);
    assert!(!c.is_write && c.string_op && !c.rep_prefix && c.access_size == 0);
    let c = with_info(1 << 5);
    assert!(!c.is_write && !c.string_op && c.rep_prefix && c.access_size == 0);
    // Reserved bits 6..32 are ignored.
    let c = with_info(0xffff_ffc0);
    assert!(!c.is_write && !c.string_op && !c.rep_prefix && c.access_size == 0);
    // Sizes: 1, 2 and 4 are widths; 0, 3, 5, 6, 7 are not.
    for (raw, want) in [
        (0u32, None),
        (1, Some(1)),
        (2, Some(2)),
        (3, None),
        (4, Some(4)),
        (5, None),
        (6, None),
        (7, None),
    ] {
        let c = with_info(raw << 1);
        assert_eq!(c.access_size, u8::try_from(raw).unwrap());
        assert_eq!(c.size_bytes(), want, "raw {raw}");
    }
}

#[test]
fn agrees_with_the_scalar_words_the_monitor_already_reads() {
    // `ExitContext` reads the port from union word 3 and `Rax` from word 4: the same words, the same values.
    let mut context = [0u8; 224];
    context[0..4].copy_from_slice(&EXIT_IO_PORT.to_le_bytes());
    for (i, w) in golden().iter().enumerate() {
        context[48 + i * 8..56 + i * 8].copy_from_slice(&w.to_le_bytes());
    }
    // VP context: ExecutionState at +8 (Cr0Pe | EferLma), Cs at +16 (long attribute), Rip at +32.
    context[8..10].copy_from_slice(&0x14u16.to_le_bytes());
    context[16..24].copy_from_slice(&7u64.to_le_bytes());
    context[24..28].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
    context[28..30].copy_from_slice(&0x10u16.to_le_bytes());
    context[30..32].copy_from_slice(&0xa09bu16.to_le_bytes());
    let exit = ExitContext::from_bytes(&context);
    let c = exit.io_port_access().expect("an io exit has a context");
    assert_eq!(c.port, exit.port);
    assert_eq!(c.rax, exit.rax);
    assert_eq!(c.execution_state, 0x14);
    assert_eq!(c.cs.base, 7);
    assert_eq!(c.cs.selector, 0x10);
    assert!(c.mode_64());
    // Any other exit reason has none.
    context[0..4].copy_from_slice(&crate::EXIT_HALT.to_le_bytes());
    assert_eq!(ExitContext::from_bytes(&context).io_port_access(), None);
}

#[test]
fn short_input_is_refused_at_every_length() {
    let full = golden();
    for n in 0..IO_CONTEXT_WORDS {
        assert_eq!(IoPortContext::decode(&full[..n]), None, "{n} words");
    }
    // Longer input decodes the same: the trailing words are not part of the context.
    let mut long = [0xffff_ffff_ffff_ffffu64; 22];
    long[..IO_CONTEXT_WORDS].copy_from_slice(&full);
    assert_eq!(IoPortContext::decode(&long), IoPortContext::decode(&full));
}

#[test]
fn hostile_words_never_panic_and_instruction_is_bounded() {
    // A seeded xorshift stream: every pattern of 12 words decodes, and the instruction slice is never past 16.
    let mut s = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s
    };
    for _ in 0..2000 {
        let words: [u64; IO_CONTEXT_WORDS] = core::array::from_fn(|_| next());
        let c = IoPortContext::decode(&words).expect("any 12 words decode");
        assert!(c.instruction().len() <= 16);
        let _ = (c.prefixes(), c.address_bits(), c.size_bytes(), c.mode_64());
        assert!(matches!(c.address_bits(), 16 | 32 | 64));
    }
    let ones = [u64::MAX; IO_CONTEXT_WORDS];
    let c = IoPortContext::decode(&ones).unwrap();
    assert_eq!(c.instruction_byte_count, 0xff);
    assert_eq!(c.instruction().len(), 16);
    let zeros = [0u64; IO_CONTEXT_WORDS];
    assert_eq!(IoPortContext::decode(&zeros).unwrap().instruction(), &[]);
}

#[test]
fn prefixes_and_address_width() {
    let with = |bytes: &[u8], state: u16, attributes: u16| {
        let mut c = IoPortContext::decode(&[0u64; IO_CONTEXT_WORDS]).unwrap();
        c.instruction_byte_count = u8::try_from(bytes.len()).unwrap();
        c.instruction_bytes[..bytes.len()].copy_from_slice(bytes);
        c.with_vp_context(
            state,
            SegmentInfo {
                attributes,
                ..EMPTY_SEGMENT
            },
        )
    };
    // Real mode (Cr0Pe clear): 16 bits, 32 with 0x67.
    assert_eq!(with(&[0xf3, 0x6d], 0, 0).address_bits(), 16);
    assert_eq!(with(&[0x67, 0xf3, 0x6d], 0, 0).address_bits(), 32);
    // Protected mode with a Default code segment: 32, 16 with 0x67; without Default: 16, 32 with 0x67.
    assert_eq!(with(&[0x6d], 4, 0xc09b).address_bits(), 32);
    assert_eq!(with(&[0x67, 0x6d], 4, 0xc09b).address_bits(), 16);
    assert_eq!(with(&[0x6d], 4, 0x809b).address_bits(), 16);
    assert_eq!(with(&[0x67, 0x6d], 4, 0x809b).address_bits(), 32);
    // 64-bit mode: Cr0Pe | EferLma and Long: 64, 32 with 0x67. LMA without Long is compatibility mode, a 32-bit
    // segment here.
    assert_eq!(with(&[0x6d], 0x14, 0xa09b).address_bits(), 64);
    assert_eq!(with(&[0x67, 0x6d], 0x14, 0xa09b).address_bits(), 32);
    assert_eq!(with(&[0x6d], 0x14, 0xc09b).address_bits(), 32);
    assert!(!with(&[0x6d], 0x14, 0xc09b).mode_64());
    // The scan stops at the opcode: a 0x67 byte after it is not a prefix.
    assert_eq!(with(&[0x6d, 0x67], 4, 0xc09b).address_bits(), 32);
    // Segment overrides: the last one wins; none when absent.
    assert_eq!(with(&[0x6e], 4, 0xc09b).prefixes(), (false, None));
    assert_eq!(
        with(&[0x2e, 0x65, 0xf3, 0x6e], 4, 0xc09b).prefixes(),
        (false, Some(SegmentOverride::Gs))
    );
    for (b, want) in [
        (0x26, SegmentOverride::Es),
        (0x2e, SegmentOverride::Cs),
        (0x36, SegmentOverride::Ss),
        (0x3e, SegmentOverride::Ds),
        (0x64, SegmentOverride::Fs),
        (0x65, SegmentOverride::Gs),
    ] {
        assert_eq!(with(&[b, 0x6e], 4, 0).prefixes().1, Some(want));
    }
}
