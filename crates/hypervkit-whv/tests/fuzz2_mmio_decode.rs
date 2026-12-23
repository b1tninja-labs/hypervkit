//! Seeded, deterministic, dependency-free fuzz of `hypervkit_whv::mmio_decode::{MmioInsn, StringInsn}::decode` through
//! the public API only, in all three code modes.
//!
//! Three kinds of check:
//!
//! 1. **A table of assembled encodings.** Encodings are assembled here from fields (prefix bytes in any order, an
//!    optional `REX`, one of the handled forms or an unhandled opcode, every `ModRM` shape of 16-bit and 32/64-bit
//!    addressing with its `SIB` and displacement, immediates, `moffs`). The expected result is computed from the
//!    fields (sizes, register numbering, the `0x66`/`0x67` toggles, `REX.W`, the high-byte registers, the 15-byte
//!    limit and the order in which the decoder refuses) and not from the decoder, and must equal the decoded value.
//!    Every encoding that decodes must decode to exactly its length, ignore trailing bytes, and be refused as
//!    `Truncated` at every strict prefix.
//! 2. **Every prefix combination.** All 2^11 subsets of the eleven prefix bytes, every `REX` byte and none, in each of the
//!    three modes, in front of each of the handled forms and the string opcodes, against the same model.
//! 3. **Random byte strings** (biased towards prefix, opcode and `ModRM` bytes) in every mode: no panic, the length is 1
//!    to 15 and no more than the input, decoding the first `len` bytes gives the same value, every strict prefix of an
//!    accepted encoding is `Truncated`, an error other than `Truncated` does not change when bytes are appended, a
//!    `Truncated` result never comes with 15 or more bytes, and the two decoders agree on what is a string
//!    instruction.
//!
//! A last test checks `store_value` and `load_result` against a model on the assembled encodings.
#![allow(
    clippy::cast_possible_truncation,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::items_after_statements,
    clippy::doc_markdown,
    clippy::struct_excessive_bools
)]

use hypervkit_whv::mmio_decode::{
    CodeMode, Direction, Extend, Gpr, MAX_INSN_LEN, MmioInsn, Refusal, Segment, StringInsn,
    StringOp,
};

use CodeMode::{Bits16 as B16, Bits32 as B32, Bits64 as B64};

struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn byte(&mut self) -> u8 {
        (self.next() >> 24) as u8
    }
    fn pick<T: Copy>(&mut self, v: &[T]) -> T {
        v[self.below(v.len() as u64) as usize]
    }
}

/// The eleven prefix bytes: operand size, address size, lock, repne, rep, and the six segment overrides.
const PREFIXES: [u8; 11] = [
    0x66, 0x67, 0xf0, 0xf2, 0xf3, 0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65,
];
const MODES: [CodeMode; 3] = [B16, B32, B64];

fn is_prefix_byte(b: u8) -> bool {
    PREFIXES.contains(&b) || (0x40..=0x4f).contains(&b)
}

fn segment_of(b: u8) -> Option<Segment> {
    match b {
        0x26 => Some(Segment::Es),
        0x2e => Some(Segment::Cs),
        0x36 => Some(Segment::Ss),
        0x3e => Some(Segment::Ds),
        0x64 => Some(Segment::Fs),
        0x65 => Some(Segment::Gs),
        _ => None,
    }
}

fn is_string_opcode(b: u8) -> bool {
    matches!(b, 0x6c..=0x6f | 0xa4..=0xa7 | 0xaa..=0xaf)
}

/// The 15-byte budget of the decoder: consuming a byte past it is `TooLong`.
struct Take {
    at: usize,
}

impl Take {
    fn take(&mut self, n: usize) -> Result<(), Refusal> {
        if self.at + n > MAX_INSN_LEN {
            return Err(Refusal::TooLong);
        }
        self.at += n;
        Ok(())
    }
}

fn mask(size: u8) -> u64 {
    if size >= 8 {
        u64::MAX
    } else {
        (1u64 << (u32::from(size) * 8)) - 1
    }
}

// ---- the assembler ----

#[derive(Clone, Debug)]
enum Form {
    /// `88`-`8B`.
    Mov(u8),
    /// `A0`-`A3`.
    Moffs(u8),
    /// `C6`, `C7`.
    MovImm(u8),
    /// `0F B6`, `B7`, `BE`, `BF`.
    Movx(u8),
    /// `63`.
    Movsxd,
    /// Any other opcode bytes (no `ModRM` is modelled): string opcodes, `8C`, `8E`, `0F 38`, ...
    Raw(Vec<u8>),
}

impl Form {
    fn opcode0(&self) -> u8 {
        match self {
            Form::Mov(o) | Form::Moffs(o) | Form::MovImm(o) => *o,
            Form::Movx(_) => 0x0f,
            Form::Movsxd => 0x63,
            Form::Raw(v) => v[0],
        }
    }
}

#[derive(Clone, Debug)]
struct Spec {
    mode: CodeMode,
    pre: Vec<u8>,
    rex: Option<u8>,
    /// A byte placed right after a `REX` in 64-bit mode (a prefix or another `REX`).
    after_rex: Option<u8>,
    form: Form,
    md: u8,
    rm: u8,
    reg: u8,
    sib: u8,
    /// Displacement, immediate and `moffs` bytes (cut to what the form needs).
    filler: Vec<u8>,
}

struct Flags {
    op66: bool,
    op67: bool,
    lock: bool,
    rep: bool,
    segment: Option<Segment>,
}

fn flags(pre: &[u8]) -> Flags {
    Flags {
        op66: pre.contains(&0x66),
        op67: pre.contains(&0x67),
        lock: pre.contains(&0xf0),
        rep: pre.iter().any(|b| matches!(b, 0xf2 | 0xf3)),
        segment: pre.iter().rev().find_map(|b| segment_of(*b)),
    }
}

fn rex64(s: &Spec) -> bool {
    s.mode == B64 && s.rex.is_some()
}

/// The operand size by the table of the architecture: 16-bit code defaults to 2 and `0x66` makes 4, the other two modes
/// default to 4 and `0x66` makes 2; `REX.W` makes 8.
fn operand_size(s: &Spec, f: &Flags) -> u8 {
    if rex64(s) && s.rex.unwrap() & 8 != 0 {
        return 8;
    }
    match (s.mode, f.op66) {
        (B16, false) | (B32 | B64, true) => 2,
        (B16, true) | (B32 | B64, false) => 4,
    }
}

fn address_size(s: &Spec, f: &Flags) -> u8 {
    match (s.mode, f.op67) {
        (B16, false) | (B32, true) => 2,
        (B16 | B64, true) | (B32, false) => 4,
        (B64, false) => 8,
    }
}

/// The length of a `ModRM` operand: the `ModRM` byte, the `SIB` if present and the displacement.
fn modrm_len(addr: u8, md: u8, rm: u8, sib: u8) -> usize {
    if addr == 2 {
        1 + match md {
            1 => 1,
            2 => 2,
            _ if rm == 6 => 2,
            _ => 0,
        }
    } else {
        let has_sib = rm == 4;
        let disp = match md {
            1 => 1,
            2 => 4,
            _ if rm == 5 => 4,
            _ if has_sib && sib & 7 == 5 => 4,
            _ => 0,
        };
        1 + usize::from(has_sib) + disp
    }
}

fn build(s: &Spec) -> Vec<u8> {
    let f = flags(&s.pre);
    let addr = address_size(s, &f);
    let osz = operand_size(s, &f);
    let mut v = s.pre.clone();
    if let Some(r) = s.rex {
        v.push(r);
        if s.mode == B64 {
            if let Some(a) = s.after_rex {
                v.push(a);
            }
        }
    }
    let modrm = |v: &mut Vec<u8>| {
        v.push(s.md << 6 | s.reg << 3 | s.rm);
        if s.md != 3 {
            if addr != 2 && s.rm == 4 {
                v.push(s.sib);
            }
            let extra =
                modrm_len(addr, s.md, s.rm, s.sib) - 1 - usize::from(addr != 2 && s.rm == 4);
            v.extend((0..extra).map(|i| s.filler[i % s.filler.len()]));
        }
    };
    match &s.form {
        Form::Mov(o) => {
            v.push(*o);
            modrm(&mut v);
        }
        Form::Moffs(o) => {
            v.push(*o);
            v.extend((0..usize::from(addr)).map(|i| s.filler[i % s.filler.len()]));
        }
        Form::MovImm(o) => {
            v.push(*o);
            modrm(&mut v);
            let n = if *o == 0xc6 {
                1
            } else {
                usize::from(osz.min(4))
            };
            v.extend((0..n).map(|i| s.filler[(i + 3) % s.filler.len()]));
        }
        Form::Movx(o) => {
            v.extend_from_slice(&[0x0f, *o]);
            modrm(&mut v);
        }
        Form::Movsxd => {
            v.push(0x63);
            modrm(&mut v);
        }
        Form::Raw(bytes) => v.extend_from_slice(bytes),
    }
    v
}

/// What `MmioInsn::decode` must return for the complete encoding `build(s)`.
fn model_mmio(s: &Spec) -> Result<MmioInsn, Refusal> {
    let f = flags(&s.pre);
    let mut t = Take { at: 0 };
    // The prefixes and the first byte that is not one.
    t.take(s.pre.len() + 1)?;
    let opcode = if rex64(s) {
        t.take(1)?;
        if s.after_rex.is_some_and(is_prefix_byte) {
            return Err(Refusal::RexNotAdjacent);
        }
        s.form.opcode0()
    } else if let Some(r) = s.rex {
        // Outside 64-bit mode the byte 0x40-0x4F is the opcode (inc/dec).
        r
    } else {
        s.form.opcode0()
    };
    let addr = address_size(s, &f);
    let osz = operand_size(s, &f);
    let rex_w = rex64(s) && s.rex.unwrap() & 8 != 0;
    let rex_r = if rex64(s) && s.rex.unwrap() & 4 != 0 {
        8
    } else {
        0
    };
    if is_string_opcode(opcode) {
        return Err(Refusal::StringOperation(opcode));
    }
    if f.lock {
        return Err(Refusal::Lock);
    }
    if f.rep {
        return Err(Refusal::RepPrefix);
    }
    let gpr = |field: u8, size: u8| {
        let id = field | rex_r;
        if size == 1 && !rex64(s) && (4..8).contains(&id) {
            Gpr {
                id: id - 4,
                high_byte: true,
            }
        } else {
            Gpr {
                id,
                high_byte: false,
            }
        }
    };
    let rip = s.mode == B64 && addr != 2 && s.md == 0 && s.rm == 5;
    // Reads a ModRM operand; the refusal for a register operand comes right after the ModRM byte.
    let modrm = |t: &mut Take| -> Result<(), Refusal> {
        t.take(1)?;
        if s.md == 3 {
            return Err(Refusal::RegisterOperand);
        }
        t.take(modrm_len(addr, s.md, s.rm, s.sib) - 1)
    };
    let done = |at: usize, d, a, r, e, reg, imm, moffs, rip| MmioInsn {
        len: at as u8,
        direction: d,
        access_size: a,
        reg_size: r,
        extend: e,
        reg,
        imm,
        addr_size: addr,
        moffs,
        rip_relative: rip,
        segment: f.segment,
    };
    match opcode {
        0x88..=0x8b => {
            let size = if opcode & 1 == 0 { 1 } else { osz };
            modrm(&mut t)?;
            let d = if opcode < 0x8a {
                Direction::Store
            } else {
                Direction::Load
            };
            Ok(done(
                t.at,
                d,
                size,
                size,
                Extend::None,
                Some(gpr(s.reg, size)),
                None,
                false,
                rip,
            ))
        }
        0x8c | 0x8e => Err(Refusal::SegmentRegisterMove(opcode)),
        0xa0..=0xa3 => {
            t.take(usize::from(addr))?;
            let size = if opcode & 1 == 0 { 1 } else { osz };
            let d = if opcode < 0xa2 {
                Direction::Load
            } else {
                Direction::Store
            };
            let rax = Some(Gpr {
                id: 0,
                high_byte: false,
            });
            Ok(done(
                t.at,
                d,
                size,
                size,
                Extend::None,
                rax,
                None,
                true,
                false,
            ))
        }
        0xc6 | 0xc7 => {
            let size = if opcode == 0xc6 { 1 } else { osz };
            modrm(&mut t)?;
            if s.reg != 0 {
                return Err(Refusal::OpcodeExtension {
                    opcode,
                    extension: s.reg,
                });
            }
            let n = usize::from(size.min(4));
            t.take(n)?;
            let at = t.at;
            // The immediate bytes are the filler bytes the assembler appended.
            let bytes = build(s);
            let mut raw = 0u64;
            for (i, b) in bytes[at - n..at].iter().enumerate() {
                raw |= u64::from(*b) << (8 * i);
            }
            let imm = if size == 8 && raw & 0x8000_0000 != 0 {
                raw | 0xffff_ffff_0000_0000
            } else {
                raw & mask(size)
            };
            Ok(done(
                at,
                Direction::Store,
                size,
                size,
                Extend::None,
                None,
                Some(imm),
                false,
                rip,
            ))
        }
        0x63 if s.mode == B64 => {
            if !rex_w {
                return Err(Refusal::MovsxdWithoutRexW);
            }
            modrm(&mut t)?;
            Ok(done(
                t.at,
                Direction::Load,
                4,
                8,
                Extend::Sign,
                Some(gpr(s.reg, 8)),
                None,
                false,
                rip,
            ))
        }
        0x0f => {
            let second = match &s.form {
                Form::Movx(o) => *o,
                Form::Raw(v) => v[1],
                _ => unreachable!("0F is only assembled for these forms"),
            };
            t.take(1)?;
            let (access, extend) = match second {
                0xb6 => (1, Extend::Zero),
                0xb7 => (2, Extend::Zero),
                0xbe => (1, Extend::Sign),
                0xbf => (2, Extend::Sign),
                0x38 | 0x3a => return Err(Refusal::ThreeByteOpcode(second)),
                other => return Err(Refusal::TwoByteOpcode(other)),
            };
            modrm(&mut t)?;
            Ok(done(
                t.at,
                Direction::Load,
                access,
                osz,
                extend,
                Some(gpr(s.reg, osz)),
                None,
                false,
                rip,
            ))
        }
        other => Err(Refusal::Opcode(other)),
    }
}

/// What `StringInsn::decode` must return for the complete encoding.
fn model_string(s: &Spec) -> Result<StringInsn, Refusal> {
    let f = flags(&s.pre);
    let mut t = Take { at: 0 };
    t.take(s.pre.len() + 1)?;
    let opcode = if rex64(s) {
        t.take(1)?;
        if s.after_rex.is_some_and(is_prefix_byte) {
            return Err(Refusal::RexNotAdjacent);
        }
        s.form.opcode0()
    } else if let Some(r) = s.rex {
        r
    } else {
        s.form.opcode0()
    };
    let op = match opcode {
        0xa4 | 0xa5 => StringOp::Movs,
        0xaa | 0xab => StringOp::Stos,
        b if is_string_opcode(b) => return Err(Refusal::StringOperation(b)),
        b => return Err(Refusal::Opcode(b)),
    };
    if f.lock {
        return Err(Refusal::Lock);
    }
    Ok(StringInsn {
        op,
        elem_size: if opcode & 1 == 0 {
            1
        } else {
            operand_size(s, &f)
        },
        rep: f.rep,
        addr_size: address_size(s, &f),
        segment: f.segment,
        len: t.at as u8,
    })
}

/// Checks one assembled spec against both models, with trailing bytes and every strict prefix. Returns whether the
/// handled-form decoder accepted it.
fn check_spec(s: &Spec, rng: &mut Rng) -> (bool, bool) {
    let bytes = build(s);
    let mut padded = bytes.clone();
    for _ in 0..rng.below(5) {
        padded.push(rng.byte());
    }
    let want = model_mmio(s);
    assert_eq!(
        MmioInsn::decode(&bytes, s.mode),
        want,
        "{s:?}: {bytes:02x?}"
    );
    assert_eq!(
        MmioInsn::decode(&padded, s.mode),
        want,
        "{s:?}: trailing bytes"
    );
    let want_s = model_string(s);
    assert_eq!(
        StringInsn::decode(&bytes, s.mode),
        want_s,
        "{s:?}: {bytes:02x?}"
    );
    assert_eq!(
        StringInsn::decode(&padded, s.mode),
        want_s,
        "{s:?}: trailing bytes"
    );
    if let Ok(i) = &want {
        assert_eq!(
            usize::from(i.len),
            bytes.len(),
            "{s:?}: the length is the whole encoding"
        );
        for k in 0..bytes.len() {
            assert_eq!(
                MmioInsn::decode(&bytes[..k], s.mode),
                Err(Refusal::Truncated),
                "{s:?}: strict prefix of {k} bytes"
            );
        }
    }
    if let Ok(i) = &want_s {
        // A raw form may carry bytes after the opcode, which the string decoder never reads.
        let len = usize::from(i.len);
        assert!(len <= bytes.len());
        for k in 0..len {
            assert_eq!(
                StringInsn::decode(&bytes[..k], s.mode),
                Err(Refusal::Truncated),
                "{s:?}: prefix {k}"
            );
        }
    }
    (want.is_ok(), want_s.is_ok())
}

fn base_spec(mode: CodeMode, form: Form) -> Spec {
    Spec {
        mode,
        pre: Vec::new(),
        rex: None,
        after_rex: None,
        form,
        md: 0,
        rm: 0,
        reg: 0,
        sib: 0,
        filler: vec![0x11, 0x82, 0xf3, 0x94, 0x25, 0xa6, 0x37, 0xc8],
    }
}

fn handled_forms() -> Vec<Form> {
    let mut v = Vec::new();
    for o in [0x88, 0x89, 0x8a, 0x8b] {
        v.push(Form::Mov(o));
    }
    for o in [0xa0, 0xa1, 0xa2, 0xa3] {
        v.push(Form::Moffs(o));
    }
    for o in [0xc6, 0xc7] {
        v.push(Form::MovImm(o));
    }
    for o in [0xb6, 0xb7, 0xbe, 0xbf] {
        v.push(Form::Movx(o));
    }
    v.push(Form::Movsxd);
    v
}

fn raw_forms() -> Vec<Form> {
    let mut v: Vec<Form> = [
        0x8cu8, 0x8e, 0xa4, 0xa5, 0xa6, 0xa7, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf, 0x6c, 0x6d, 0x6e,
        0x6f, 0x00, 0x90, 0xff, 0x8d, 0xc4, 0xc5,
    ]
    .iter()
    .map(|b| Form::Raw(vec![*b, 0x05, 0, 0, 0, 0, 0, 0]))
    .collect();
    for second in [
        0x38u8, 0x3a, 0x1f, 0x05, 0x10, 0x28, 0xb0, 0xb1, 0xc7, 0xaf, 0x00,
    ] {
        v.push(Form::Raw(vec![0x0f, second, 0x05, 0, 0, 0, 0, 0]));
    }
    v
}

#[test]
fn assembled_encodings_decode_to_their_fields_and_refuse_every_strict_prefix() {
    let mut rng = Rng::new(0x3310_0001);
    let (mut ok, mut total, mut string_ok) = (0u32, 0u32, 0u32);
    let rexes = [
        None,
        Some(0x40),
        Some(0x41),
        Some(0x44),
        Some(0x48),
        Some(0x4c),
        Some(0x4f),
    ];
    let pres: [&[u8]; 7] = [
        &[],
        &[0x66],
        &[0x67],
        &[0x66, 0x67],
        &[0x2e],
        &[0x65, 0x26],
        &[0x67, 0x64, 0x66],
    ];
    for form in handled_forms() {
        for &mode in &MODES {
            for &rex in &rexes {
                for pre in pres {
                    // The full ModRM space (every md, rm, SIB shape and a few reg fields) for each combination.
                    for md in 0..4u8 {
                        for rm in 0..8u8 {
                            for sib in [0x00u8, 0x05, 0x25, 0xc4] {
                                if sib != 0 && rm != 4 {
                                    continue;
                                }
                                for reg in [0u8, 4, 7] {
                                    let mut s = base_spec(mode, form.clone());
                                    s.pre = pre.to_vec();
                                    s.rex = rex;
                                    s.md = md;
                                    s.rm = rm;
                                    s.sib = sib;
                                    s.reg = reg;
                                    let (a, b) = check_spec(&s, &mut rng);
                                    total += 1;
                                    ok += u32::from(a);
                                    string_ok += u32::from(b);
                                    if matches!(form, Form::Moffs(_)) {
                                        break;
                                    }
                                }
                                if matches!(form, Form::Moffs(_)) {
                                    break;
                                }
                            }
                            if matches!(form, Form::Moffs(_)) {
                                break;
                            }
                        }
                        if matches!(form, Form::Moffs(_)) {
                            break;
                        }
                    }
                }
            }
        }
    }
    assert!(total > 20_000, "{total} encodings assembled");
    assert!(ok > 8_000, "{ok} of them decode");
    assert_eq!(string_ok, 0, "no handled form is a string instruction");
}

#[test]
fn every_subset_of_the_prefix_bytes_in_every_mode_in_front_of_each_form() {
    let mut rng = Rng::new(0x3310_0002);
    let mut forms = vec![
        Form::Mov(0x8b),
        Form::Mov(0x88),
        Form::Moffs(0xa1),
        Form::MovImm(0xc7),
        Form::Movx(0xb6),
        Form::Movsxd,
    ];
    forms.extend(
        [0xa4u8, 0xa5, 0xaa, 0xab, 0xa6, 0x6c, 0x8c]
            .map(|b| Form::Raw(vec![b, 0, 0, 0, 0, 0, 0, 0])),
    );
    let rexes = [
        None,
        Some(0x40u8),
        Some(0x44),
        Some(0x48),
        Some(0x4c),
        Some(0x4f),
    ];
    let (mut total, mut ok, mut string_ok) = (0u32, 0u32, 0u32);
    for subset in 0u32..(1 << PREFIXES.len()) {
        // The prefix bytes of the subset, in table order and in reverse order (the last segment override wins).
        let fwd: Vec<u8> = (0..PREFIXES.len())
            .filter(|i| subset >> i & 1 == 1)
            .map(|i| PREFIXES[i])
            .collect();
        let mut rev = fwd.clone();
        rev.reverse();
        let orders = if subset % 4 == 0 {
            vec![fwd, rev]
        } else {
            vec![fwd]
        };
        for pre in orders {
            for &mode in &MODES {
                for &rex in &rexes {
                    for form in &forms {
                        let mut s = base_spec(mode, form.clone());
                        s.pre = pre.clone();
                        s.rex = rex;
                        s.md = 1;
                        s.rm = if matches!(form, Form::Mov(_)) { 4 } else { 0 };
                        s.sib = 0x24;
                        s.reg = 5;
                        let (a, b) = check_spec(&s, &mut rng);
                        total += 1;
                        ok += u32::from(a);
                        string_ok += u32::from(b);
                    }
                }
            }
        }
    }
    assert!(total > 400_000, "{total}");
    assert!(
        ok > 10_000 && string_ok > 5_000,
        "{ok} handled, {string_ok} string"
    );
}

fn random_spec(rng: &mut Rng) -> Spec {
    let mode = rng.pick(&MODES);
    let n_pre = rng.pick(&[0usize, 0, 0, 1, 1, 2, 3, 5, 9, 12, 13, 14, 15, 16]);
    let pre: Vec<u8> = (0..n_pre).map(|_| rng.pick(&PREFIXES)).collect();
    let rex = (rng.below(3) == 0).then(|| 0x40 + rng.below(16) as u8);
    let after_rex = (rng.below(8) == 0).then(|| {
        if rng.below(2) == 0 {
            rng.pick(&PREFIXES)
        } else {
            0x40 + rng.below(16) as u8
        }
    });
    let form = match rng.below(10) {
        0..=6 => {
            let v = handled_forms();
            v[rng.below(v.len() as u64) as usize].clone()
        }
        7 => {
            let v = raw_forms();
            v[rng.below(v.len() as u64) as usize].clone()
        }
        _ => Form::Raw(vec![
            rng.byte(),
            rng.byte(),
            rng.byte(),
            rng.byte(),
            0,
            0,
            0,
            0,
        ]),
    };
    // A raw form must not start with a prefix byte (the decoder would read it as one) or with the opcode of a form
    // the model parses from fields.
    let form = match &form {
        Form::Raw(v)
            if is_prefix_byte(v[0])
                || matches!(v[0], 0x88..=0x8b | 0xa0..=0xa3 | 0xc6 | 0xc7 | 0x63) =>
        {
            Form::Raw(vec![0x90, 0, 0, 0, 0, 0, 0, 0])
        }
        _ => form,
    };
    let form = match &form {
        // 0F plus one byte is modelled only for the second bytes the model knows; others stay Raw with a 0F first.
        Form::Raw(v) if v[0] == 0x0f => {
            let second = if matches!(v[1], 0xb6 | 0xb7 | 0xbe | 0xbf) {
                0x05
            } else {
                v[1]
            };
            Form::Raw(vec![0x0f, second, 0, 0, 0, 0, 0, 0])
        }
        _ => form,
    };
    let filler: Vec<u8> = (0..8).map(|_| rng.byte()).collect();
    Spec {
        mode,
        pre,
        rex,
        after_rex,
        form,
        md: rng.below(4) as u8,
        rm: rng.below(8) as u8,
        reg: rng.below(8) as u8,
        sib: rng.byte(),
        filler,
    }
}

#[test]
fn random_assembled_specs_against_the_model() {
    let mut rng = Rng::new(0x3310_0003);
    let (mut ok, mut too_long, mut refused) = (0u32, 0u32, 0u32);
    for _ in 0..30_000 {
        let s = random_spec(&mut rng);
        let (a, _) = check_spec(&s, &mut rng);
        match model_mmio(&s) {
            Ok(_) => ok += 1,
            Err(Refusal::TooLong) => too_long += 1,
            Err(_) => refused += 1,
        }
        let _ = a;
    }
    assert!(
        ok > 3_000 && too_long > 1_000 && refused > 5_000,
        "{ok} {too_long} {refused}"
    );
}

// ---- random byte strings ----

const INTERESTING: [u8; 46] = [
    0x66, 0x67, 0xf0, 0xf2, 0xf3, 0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x40, 0x41, 0x44, 0x48, 0x4c,
    0x4f, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8e, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xaa, 0xab, 0xc6,
    0xc7, 0x63, 0x0f, 0xb6, 0xb7, 0xbe, 0xbf, 0x38, 0x3a, 0x04, 0x05, 0x24, 0x25, 0x00,
];

fn random_bytes(rng: &mut Rng) -> Vec<u8> {
    let n = rng.pick(&[0usize, 1, 2, 3, 4, 5, 6, 8, 10, 12, 14, 15, 16, 17, 20]);
    (0..n)
        .map(|_| {
            if rng.below(4) == 0 {
                rng.byte()
            } else {
                rng.pick(&INTERESTING)
            }
        })
        .collect()
}

#[test]
fn random_byte_strings_keep_the_invariants_of_both_decoders() {
    let mut rng = Rng::new(0x3310_0004);
    let (mut ok, mut sok, mut trunc, mut other) = (0u32, 0u32, 0u32, 0u32);
    for i in 0..100_000u32 {
        let bytes = random_bytes(&mut rng);
        let tail: Vec<u8> = (0..rng.below(6)).map(|_| rng.byte()).collect();
        let mut longer = bytes.clone();
        longer.extend_from_slice(&tail);
        for mode in MODES {
            let m = MmioInsn::decode(&bytes, mode);
            let st = StringInsn::decode(&bytes, mode);
            // Mmio decoder.
            match &m {
                Ok(insn) => {
                    ok += 1;
                    let len = usize::from(insn.len);
                    assert!(
                        (1..=MAX_INSN_LEN).contains(&len) && len <= bytes.len(),
                        "{i}: {bytes:02x?} {m:?}"
                    );
                    assert_eq!(MmioInsn::decode(&bytes[..len], mode), m, "{i}: exact bytes");
                    assert_eq!(MmioInsn::decode(&longer, mode), m, "{i}: longer");
                    for k in 0..len {
                        assert_eq!(
                            MmioInsn::decode(&bytes[..k], mode),
                            Err(Refusal::Truncated),
                            "{i}: {bytes:02x?} prefix {k}"
                        );
                    }
                    assert!(
                        matches!(insn.access_size, 1 | 2 | 4 | 8)
                            && matches!(insn.reg_size, 1 | 2 | 4 | 8)
                    );
                    assert!(matches!(insn.addr_size, 2 | 4 | 8));
                    assert!(insn.access_size <= insn.reg_size);
                    assert_eq!(insn.imm.is_some(), insn.reg.is_none());
                    assert!(!(insn.moffs && insn.rip_relative));
                    assert!(insn.rip_relative <= (mode == B64));
                    if let Some(r) = insn.reg {
                        assert!(r.id < 16 && (!r.high_byte || (insn.reg_size == 1 && r.id < 4)));
                    }
                    // Both value helpers are total.
                    let regs = [0x0123_4567_89ab_cdefu64; 16];
                    let _ = insn.store_value(&regs);
                    let _ = insn.load_result(u64::MAX, 0xffff_ffff_ffff_ffff);
                    // A handled mov is never a string instruction.
                    assert!(
                        matches!(
                            st,
                            Err(Refusal::Opcode(_) | Refusal::Truncated | Refusal::RexNotAdjacent)
                        ),
                        "{i}: {bytes:02x?} {st:?}"
                    );
                }
                Err(Refusal::Truncated) => {
                    trunc += 1;
                    assert!(
                        bytes.len() < MAX_INSN_LEN,
                        "{i}: truncated with {} bytes",
                        bytes.len()
                    );
                    for k in 0..bytes.len() {
                        assert_eq!(
                            MmioInsn::decode(&bytes[..k], mode),
                            Err(Refusal::Truncated),
                            "{i}"
                        );
                    }
                }
                Err(e) => {
                    other += 1;
                    assert_eq!(
                        MmioInsn::decode(&longer, mode),
                        Err(*e),
                        "{i}: {bytes:02x?}"
                    );
                }
            }
            // String decoder.
            match &st {
                Ok(insn) => {
                    sok += 1;
                    let len = usize::from(insn.len);
                    assert!(
                        (1..=MAX_INSN_LEN).contains(&len) && len <= bytes.len(),
                        "{i}: {bytes:02x?}"
                    );
                    assert_eq!(StringInsn::decode(&bytes[..len], mode), st, "{i}");
                    assert_eq!(StringInsn::decode(&longer, mode), st, "{i}");
                    for k in 0..len {
                        assert_eq!(
                            StringInsn::decode(&bytes[..k], mode),
                            Err(Refusal::Truncated),
                            "{i}: prefix {k}"
                        );
                    }
                    assert!(
                        matches!(insn.elem_size, 1 | 2 | 4 | 8)
                            && matches!(insn.addr_size, 2 | 4 | 8)
                    );
                    // The other decoder names the same opcode as a string operation.
                    let Err(Refusal::StringOperation(op)) = m else {
                        panic!(
                            "{i}: {bytes:02x?} {mode:?}: string decoder accepted, mmio gave {m:?}"
                        );
                    };
                    assert!(matches!(op, 0xa4 | 0xa5 | 0xaa | 0xab));
                    assert_eq!(insn.elem_size == 1, op & 1 == 0);
                    assert_eq!(
                        insn.op,
                        if op < 0xa8 {
                            StringOp::Movs
                        } else {
                            StringOp::Stos
                        }
                    );
                }
                Err(Refusal::Truncated) => {
                    assert!(bytes.len() < MAX_INSN_LEN, "{i}");
                }
                Err(e) => {
                    assert_eq!(
                        StringInsn::decode(&longer, mode),
                        Err(*e),
                        "{i}: {bytes:02x?}"
                    );
                }
            }
        }
    }
    assert!(
        ok > 2_000 && sok > 2_000 && trunc > 20_000 && other > 100_000,
        "{ok} {sok} {trunc} {other}"
    );
}

// ---- the value helpers ----

#[test]
fn store_value_and_load_result_against_a_model_on_assembled_encodings() {
    let mut rng = Rng::new(0x3310_0005);
    let mut checked = 0u32;
    for _ in 0..30_000 {
        let s = random_spec(&mut rng);
        let bytes = build(&s);
        let Ok(insn) = MmioInsn::decode(&bytes, s.mode) else {
            continue;
        };
        checked += 1;
        let mut regs = [0u64; 16];
        for r in &mut regs {
            *r = rng.next();
        }
        let loaded = rng.next();
        let old = rng.next();
        match insn.direction {
            Direction::Load => {
                assert_eq!(insn.store_value(&regs), None);
                let reg = insn.reg.unwrap();
                // The value written to the register, from the architecture's rules.
                let a = u32::from(insn.access_size) * 8;
                let mut v = loaded & mask(insn.access_size);
                if insn.extend == Extend::Sign
                    && a < u32::from(insn.reg_size) * 8
                    && (v >> (a - 1)) & 1 == 1
                {
                    v |= !mask(insn.access_size);
                }
                let want = match (insn.reg_size, reg.high_byte) {
                    (8, _) => v,
                    (4, _) => v & 0xffff_ffff,
                    (2, _) => (old & !0xffff) | (v & 0xffff),
                    (1, true) => (old & !0xff00) | ((v & 0xff) << 8),
                    (1, false) => (old & !0xff) | (v & 0xff),
                    _ => unreachable!(),
                };
                assert_eq!(insn.load_result(old, loaded), want, "{insn:?}");
            }
            Direction::Store => {
                assert_eq!(insn.load_result(old, loaded), old);
                let want = match (insn.imm, insn.reg) {
                    (Some(imm), None) => imm & mask(insn.access_size),
                    (None, Some(r)) => {
                        let full = regs[usize::from(r.id)];
                        (if r.high_byte { full >> 8 } else { full }) & mask(insn.access_size)
                    }
                    _ => unreachable!("{insn:?}"),
                };
                assert_eq!(insn.store_value(&regs), Some(want), "{insn:?}");
            }
        }
    }
    assert!(checked > 2_000, "{checked}");
}
