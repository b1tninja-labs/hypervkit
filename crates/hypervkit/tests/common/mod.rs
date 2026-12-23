//! Hand-assembled Multiboot-1 ELF32 test kernels, built byte by byte. No binary file is kept in the repository.
//!
//! Both kernels are one `PT_LOAD` segment at 1 MiB with file offset 0, the Multiboot header at file offset 84 (inside
//! the first 8 KiB, 4-byte aligned) and the entry point right after it. They talk to the model's COM1 (port 0x3F8; the
//! model's UART always reads "transmitter empty", so the kernels do not poll) and end by writing `SLP_EN | S5` to the
//! hardware-reduced sleep control register at port 0x608, which the monitor reports as `Ending::GuestPoweredOff`.

#![allow(dead_code)] // each test target uses some of these

use std::collections::HashMap;

/// The bootloader magic a Multiboot kernel finds in EAX (`hypervkit_boot::bootinfo::BOOTLOADER_MAGIC`), written out here
/// so the kernel does not borrow its expectation from the code under test.
pub const EXPECTED_EAX: u32 = 0x2BAD_B002;
/// Load address of the single segment.
pub const LOAD_ADDR: u32 = 0x10_0000;
/// Header flags: bit 0 page-align modules, bit 1 memory information.
pub const HEADER_FLAGS: u32 = 0x0000_0003;

/// A two-pass assembler for the handful of instructions the kernels use: labels, rel8/rel32 branches, absolute data
/// addresses.
struct Asm {
    base: u32,
    code: Vec<u8>,
    labels: HashMap<&'static str, usize>,
    rel8: Vec<(usize, &'static str)>,
    rel32: Vec<(usize, &'static str)>,
    abs32: Vec<(usize, &'static str)>,
    strings: Vec<(&'static str, Vec<u8>)>,
}

impl Asm {
    fn new(base: u32) -> Self {
        Self {
            base,
            code: Vec::new(),
            labels: HashMap::new(),
            rel8: Vec::new(),
            rel32: Vec::new(),
            abs32: Vec::new(),
            strings: Vec::new(),
        }
    }

    fn b(&mut self, bytes: &[u8]) -> &mut Self {
        self.code.extend_from_slice(bytes);
        self
    }

    fn label(&mut self, name: &'static str) -> &mut Self {
        assert!(
            self.labels.insert(name, self.code.len()).is_none(),
            "{name}"
        );
        self
    }

    /// A short branch: `op rel8` (`0xEB` jmp, `0x74` jz, `0x75` jnz, `0x73` jae).
    fn j8(&mut self, op: u8, to: &'static str) -> &mut Self {
        self.code.push(op);
        self.rel8.push((self.code.len(), to));
        self.code.push(0);
        self
    }

    /// A near conditional branch `0F op rel32` (`0x85` jnz, `0x84` jz).
    fn jcc32(&mut self, op: u8, to: &'static str) -> &mut Self {
        self.code.extend_from_slice(&[0x0F, op]);
        self.rel32.push((self.code.len(), to));
        self.code.extend_from_slice(&[0; 4]);
        self
    }

    fn call(&mut self, to: &'static str) -> &mut Self {
        self.code.push(0xE8);
        self.rel32.push((self.code.len(), to));
        self.code.extend_from_slice(&[0; 4]);
        self
    }

    /// `mov esi, imm32` with the address of a label.
    fn mov_esi(&mut self, to: &'static str) -> &mut Self {
        self.code.push(0xBE);
        self.abs32.push((self.code.len(), to));
        self.code.extend_from_slice(&[0; 4]);
        self
    }

    /// `mov esi, label; call print_str`.
    fn say(&mut self, text: &'static str, label: &'static str) -> &mut Self {
        self.strings.push((label, [text.as_bytes(), &[0]].concat()));
        self.mov_esi(label).call("print_str")
    }

    fn finish(mut self) -> Vec<u8> {
        for (name, bytes) in std::mem::take(&mut self.strings) {
            self.labels.insert(name, self.code.len());
            self.code.extend_from_slice(&bytes);
        }
        for (at, to) in &self.rel8 {
            let target = i64::try_from(self.labels[to]).unwrap();
            let rel = target - i64::try_from(at + 1).unwrap();
            self.code[*at] = i8::try_from(rel).expect("rel8 out of range").to_le_bytes()[0];
        }
        for (at, to) in &self.rel32 {
            let target = i64::try_from(self.labels[to]).unwrap();
            let rel = i32::try_from(target - i64::try_from(at + 4).unwrap()).unwrap();
            self.code[*at..*at + 4].copy_from_slice(&rel.to_le_bytes());
        }
        for (at, to) in &self.abs32 {
            let addr = self.base + u32::try_from(self.labels[to]).unwrap();
            self.code[*at..*at + 4].copy_from_slice(&addr.to_le_bytes());
        }
        self.code
    }
}

/// The subroutines both kernels share: `putc` (AL), `print_str` (ESI, NUL-terminated), `print_hex` (EAX, eight digits)
/// and `power_off`. `putc` clobbers DX, `print_hex` ECX and EDX; EBX (the information structure) is never touched.
fn subroutines(a: &mut Asm) {
    a.label("putc");
    a.b(&[0x66, 0xBA, 0xF8, 0x03]); // mov dx, 0x3f8
    a.b(&[0xEE]); // out dx, al
    a.b(&[0xC3]); // ret

    a.label("print_str");
    a.label("ps_loop");
    a.b(&[0xAC]); // lodsb
    a.b(&[0x84, 0xC0]); // test al, al
    a.j8(0x74, "ps_done"); // jz
    a.call("putc");
    a.j8(0xEB, "ps_loop");
    a.label("ps_done");
    a.b(&[0xC3]);

    a.label("print_hex");
    a.b(&[0xB9, 8, 0, 0, 0]); // mov ecx, 8
    a.label("ph_loop");
    a.b(&[0xC1, 0xC0, 0x04]); // rol eax, 4
    a.b(&[0x89, 0xC2]); // mov edx, eax
    a.b(&[0x83, 0xE2, 0x0F]); // and edx, 0xf
    a.b(&[0x80, 0xC2, b'0']); // add dl, '0'
    a.b(&[0x80, 0xFA, b'9']); // cmp dl, '9'
    a.j8(0x76, "ph_digit"); // jbe
    a.b(&[0x80, 0xC2, 7]); // add dl, 7
    a.label("ph_digit");
    a.b(&[0x50]); // push eax
    a.b(&[0x88, 0xD0]); // mov al, dl
    a.call("putc");
    a.b(&[0x58]); // pop eax
    a.b(&[0x49]); // dec ecx
    a.j8(0x75, "ph_loop"); // jnz
    a.b(&[0xC3]);

    a.label("power_off");
    a.b(&[0x66, 0xBA, 0x08, 0x06]); // mov dx, 0x608
    a.b(&[0xB0, 0x34]); // mov al, 0x34 (SLP_EN | SLP_TYP 5 << 2)
    a.b(&[0xEE]); // out dx, al
    a.label("park");
    a.b(&[0xF4]); // hlt
    a.j8(0xEB, "park");
}

fn newline(a: &mut Asm) {
    a.b(&[0xB0, b'\n']); // mov al, 10
    a.call("putc");
}

/// `mov eax, [ebx + off]; call print_hex; newline`.
fn show_field(a: &mut Asm, off: u8) {
    if off == 0 {
        a.b(&[0x8B, 0x03]);
    } else {
        a.b(&[0x8B, 0x43, off]);
    }
    a.call("print_hex");
    newline(a);
}

/// Wraps `code` (which starts at the entry point) in an ELF32 file with a Multiboot header.
fn wrap(code: &[u8]) -> Vec<u8> {
    const HEADER_AT: usize = 84;
    const ENTRY_AT: usize = 96;
    let total = ENTRY_AT + code.len();
    let mut v = vec![0u8; total];
    v[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    v[4] = 1; // 32-bit
    v[5] = 1; // little endian
    v[6] = 1; // version
    v[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    v[18..20].copy_from_slice(&3u16.to_le_bytes()); // EM_386
    v[20..24].copy_from_slice(&1u32.to_le_bytes());
    v[24..28].copy_from_slice(&(LOAD_ADDR + u32::try_from(ENTRY_AT).unwrap()).to_le_bytes());
    v[28..32].copy_from_slice(&52u32.to_le_bytes()); // e_phoff
    v[40..42].copy_from_slice(&52u16.to_le_bytes()); // e_ehsize
    v[42..44].copy_from_slice(&32u16.to_le_bytes()); // e_phentsize
    v[44..46].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
    let size = u32::try_from(total).unwrap();
    let ph = [1u32, 0, LOAD_ADDR, LOAD_ADDR, size, size, 5, 0x1000];
    for (i, w) in ph.iter().enumerate() {
        v[52 + 4 * i..56 + 4 * i].copy_from_slice(&w.to_le_bytes());
    }
    let magic = 0x1BAD_B002u32;
    v[HEADER_AT..HEADER_AT + 4].copy_from_slice(&magic.to_le_bytes());
    v[HEADER_AT + 4..HEADER_AT + 8].copy_from_slice(&HEADER_FLAGS.to_le_bytes());
    let checksum = 0u32.wrapping_sub(magic).wrapping_sub(HEADER_FLAGS);
    v[HEADER_AT + 8..HEADER_AT + 12].copy_from_slice(&checksum.to_le_bytes());
    v[ENTRY_AT..].copy_from_slice(code);
    v
}

fn base() -> u32 {
    LOAD_ADDR + 96
}

/// The minimal kernel: checks EAX, prints `MB OK\n` (or `MB BAD <eax in hex>\n`) and powers off.
pub fn minimal_kernel() -> Vec<u8> {
    let mut a = Asm::new(base());
    a.b(&[0xBC, 0x00, 0x00, 0x09, 0x00]); // mov esp, 0x90000
    a.b(&[0x3D]).b(&EXPECTED_EAX.to_le_bytes()); // cmp eax, magic
    a.jcc32(0x85, "bad"); // jnz
    a.say("MB OK\n", "s_ok");
    a.call("power_off");
    a.label("bad");
    a.b(&[0x50]); // push eax
    a.say("MB BAD ", "s_bad");
    a.b(&[0x58]); // pop eax
    a.call("print_hex");
    newline(&mut a);
    a.call("power_off");
    subroutines(&mut a);
    wrap(&a.finish())
}

/// The reporting kernel: after the magic check it prints, one per line, `flags=`, `lower=`, `upper=` (hex of the
/// information structure's words), `cr0=`, `efl=`, `cs=`, `ds=` and `ss=` (the register image), `cmd=` (the command line, when flag bit 2 is set), `mods=` (the count, when flag bit 3
/// is set), then for the first module `mstr=` (its string) and `mdat=` (its bytes), and `END`. On a magic mismatch it
/// prints `MB BAD <eax>` and powers off at once.
pub fn reporting_kernel() -> Vec<u8> {
    let mut a = Asm::new(base());
    a.b(&[0xBC, 0x00, 0x00, 0x09, 0x00]); // mov esp, 0x90000
    a.b(&[0x3D]).b(&EXPECTED_EAX.to_le_bytes()); // cmp eax, magic
    a.jcc32(0x85, "bad");
    a.say("MB OK\n", "s_ok");
    a.say("flags=", "s_flags");
    show_field(&mut a, 0);
    a.say("lower=", "s_lower");
    show_field(&mut a, 4);
    a.say("upper=", "s_upper");
    show_field(&mut a, 8);
    // The register image as the kernel finds it (CR0, EFLAGS, three selectors).
    a.say("cr0=", "s_cr0");
    a.b(&[0x0F, 0x20, 0xC0]); // mov eax, cr0
    a.call("print_hex");
    newline(&mut a);
    a.say("efl=", "s_efl");
    a.b(&[0x9C, 0x58]); // pushfd; pop eax
    a.call("print_hex");
    newline(&mut a);
    for (key, label, op) in [
        ("cs=", "s_cs", 0xC8u8),
        ("ds=", "s_ds", 0xD8),
        ("ss=", "s_ss", 0xD0),
    ] {
        a.say(key, label);
        a.b(&[0x8C, op]); // mov eax, sreg
        a.call("print_hex");
        newline(&mut a);
    }
    // command line
    a.b(&[0x8B, 0x03]); // mov eax, [ebx]
    a.b(&[0xA8, 0x04]); // test al, 4
    a.jcc32(0x84, "no_cmd"); // jz
    a.say("cmd=", "s_cmd");
    a.b(&[0x8B, 0x73, 0x10]); // mov esi, [ebx+16]
    a.call("print_str");
    newline(&mut a);
    a.label("no_cmd");
    // modules
    a.b(&[0x8B, 0x03]);
    a.b(&[0xA8, 0x08]); // test al, 8
    a.jcc32(0x84, "no_mods");
    a.say("mods=", "s_mods");
    show_field(&mut a, 20);
    a.b(&[0x8B, 0x7B, 0x18]); // mov edi, [ebx+24]
    a.say("mstr=", "s_mstr");
    a.b(&[0x8B, 0x77, 0x08]); // mov esi, [edi+8]
    a.call("print_str");
    newline(&mut a);
    a.say("mdat=", "s_mdat");
    a.b(&[0x8B, 0x37]); // mov esi, [edi]
    a.label("md_loop");
    a.b(&[0x3B, 0x77, 0x04]); // cmp esi, [edi+4]
    a.j8(0x73, "md_done"); // jae
    a.b(&[0xAC]); // lodsb
    a.call("putc");
    a.j8(0xEB, "md_loop");
    a.label("md_done");
    newline(&mut a);
    a.label("no_mods");
    a.say("END\n", "s_end");
    a.call("power_off");
    a.label("bad");
    a.b(&[0x50]);
    a.say("MB BAD ", "s_bad");
    a.b(&[0x58]);
    a.call("print_hex");
    newline(&mut a);
    a.call("power_off");
    subroutines(&mut a);
    wrap(&a.finish())
}

/// The value of the line `key` (for example `lower=`) in a serial transcript, as hex.
pub fn field(text: &str, key: &str) -> Option<u32> {
    let line = text.lines().find(|l| l.starts_with(key))?;
    u32::from_str_radix(line[key.len()..].trim(), 16).ok()
}
