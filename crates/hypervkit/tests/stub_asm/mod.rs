//! A local copy of the small assembler of `common/mod.rs`, extended for the string-MMIO and CLI Multiboot tests: absolute
//! 16-bit fixups, raw data blobs, a GDT built at run time, a flat 32-bit prologue and a round trip through real mode.
//! No binary file is kept in the repository; every kernel is built byte by byte here. `common/mod.rs` is not touched.
//!
//! The kernels are Multiboot-1 ELF32 files with one `PT_LOAD` segment at 1 MiB, the header at file offset 84 and the entry
//! point at offset 96. They write to COM1 (port 0x3F8) and end with `SLP_EN | S5` on port 0x608
//! (`Ending::GuestPoweredOff`).

#![allow(dead_code)] // each test target uses some of these

use std::collections::HashMap;

/// The bootloader magic a Multiboot kernel finds in EAX, written out so the kernel does not borrow it from the code under test.
pub const EXPECTED_EAX: u32 = 0x2BAD_B002;
/// Load address of the single segment.
pub const LOAD_ADDR: u32 = 0x10_0000;
/// Header flags: bit 0 page-align modules, bit 1 memory information.
pub const HEADER_FLAGS: u32 = 0x0000_0003;

/// Where the kernels keep their own GDT (built at run time) and the descriptor pointer.
pub const GDT_AT: u32 = 0x7_0000;
/// The page directory of the paging-on case.
pub const PD_AT: u32 = 0x7_1000;
/// Where the real-mode blob is copied to and run from.
pub const RM_AT: u32 = 0x8000;
/// The save area: ECX, ESI, EDI and EFLAGS after the instruction under test, then the resume vector (offset 0x10).
pub const SAVE_AT: u32 = 0x8_0000;
/// The flat code, data and the other selectors of the GDT the kernels build.
pub const SEL_CODE16: u16 = 0x08;
/// 32-bit flat code.
pub const SEL_CODE32: u16 = 0x10;
/// 32-bit flat data (base 0, limit 4 GiB).
pub const SEL_DATA: u16 = 0x18;
/// Data with base 0xFEC00000, limit 0xFFF, 32-bit.
pub const SEL_IOAPIC32: u16 = 0x20;
/// Data with base 0xFEC00000, limit 0xFFFF, 16-bit.
pub const SEL_IOAPIC16: u16 = 0x28;

/// A two-pass assembler: labels, rel8/rel32 branches, absolute 32- and 16-bit label addresses, NUL-terminated strings and raw blobs.
pub struct Asm {
    base: u32,
    pub code: Vec<u8>,
    labels: HashMap<&'static str, usize>,
    rel8: Vec<(usize, &'static str)>,
    rel32: Vec<(usize, &'static str)>,
    abs32: Vec<(usize, &'static str)>,
    abs16: Vec<(usize, &'static str)>,
    strings: Vec<(&'static str, Vec<u8>)>,
}

impl Asm {
    pub fn new(base: u32) -> Self {
        Self {
            base,
            code: Vec::new(),
            labels: HashMap::new(),
            rel8: Vec::new(),
            rel32: Vec::new(),
            abs32: Vec::new(),
            abs16: Vec::new(),
            strings: Vec::new(),
        }
    }

    pub fn b(&mut self, bytes: &[u8]) -> &mut Self {
        self.code.extend_from_slice(bytes);
        self
    }

    pub fn dw(&mut self, v: u32) -> &mut Self {
        self.b(&v.to_le_bytes())
    }

    pub fn label(&mut self, name: &'static str) -> &mut Self {
        assert!(
            self.labels.insert(name, self.code.len()).is_none(),
            "{name}"
        );
        self
    }

    /// A short branch: `op rel8` (`0xEB` jmp, `0x74` jz, `0x75` jnz, `0x73` jae, `0x76` jbe).
    pub fn j8(&mut self, op: u8, to: &'static str) -> &mut Self {
        self.code.push(op);
        self.rel8.push((self.code.len(), to));
        self.code.push(0);
        self
    }

    /// A near conditional branch `0F op rel32`.
    pub fn jcc32(&mut self, op: u8, to: &'static str) -> &mut Self {
        self.code.extend_from_slice(&[0x0F, op]);
        self.rel32.push((self.code.len(), to));
        self.code.extend_from_slice(&[0; 4]);
        self
    }

    pub fn call(&mut self, to: &'static str) -> &mut Self {
        self.code.push(0xE8);
        self.rel32.push((self.code.len(), to));
        self.code.extend_from_slice(&[0; 4]);
        self
    }

    /// Four bytes holding the absolute address of a label.
    pub fn abs32(&mut self, to: &'static str) -> &mut Self {
        self.abs32.push((self.code.len(), to));
        self.code.extend_from_slice(&[0; 4]);
        self
    }

    /// Two bytes holding the absolute address of a label.
    pub fn abs16(&mut self, to: &'static str) -> &mut Self {
        self.abs16.push((self.code.len(), to));
        self.code.extend_from_slice(&[0; 2]);
        self
    }

    /// `mov r32, imm32` (`reg` 0 eax, 1 ecx, 2 edx, 3 ebx, 4 esp, 5 ebp, 6 esi, 7 edi).
    pub fn mov_r(&mut self, reg: u8, imm: u32) -> &mut Self {
        self.code.push(0xB8 + reg);
        self.dw(imm)
    }

    /// `mov r32, label` (its absolute address).
    pub fn mov_r_label(&mut self, reg: u8, to: &'static str) -> &mut Self {
        self.code.push(0xB8 + reg);
        self.abs32(to)
    }

    /// `mov dword [addr], imm32`.
    pub fn mov_mem32(&mut self, addr: u32, imm: u32) -> &mut Self {
        self.b(&[0xC7, 0x05]);
        self.dw(addr);
        self.dw(imm)
    }

    /// `mov eax, [addr]`.
    pub fn load_eax(&mut self, addr: u32) -> &mut Self {
        self.b(&[0xA1]);
        self.dw(addr)
    }

    /// `mov [addr], eax`.
    pub fn store_eax(&mut self, addr: u32) -> &mut Self {
        self.b(&[0xA3]);
        self.dw(addr)
    }

    /// `mov esi, label; call print_str`.
    pub fn say(&mut self, text: &'static str, label: &'static str) -> &mut Self {
        self.strings.push((label, [text.as_bytes(), &[0]].concat()));
        self.mov_r_label(6, label).call("print_str")
    }

    /// Raw bytes after the code, at `label`.
    pub fn blob(&mut self, label: &'static str, bytes: Vec<u8>) -> &mut Self {
        self.strings.push((label, bytes));
        self
    }

    pub fn finish(mut self) -> Vec<u8> {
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
        for (at, to) in &self.abs16 {
            let addr = u16::try_from(self.base + u32::try_from(self.labels[to]).unwrap()).unwrap();
            self.code[*at..*at + 2].copy_from_slice(&addr.to_le_bytes());
        }
        self.code
    }
}

/// `putc` (AL), `print_str` (ESI), `print_hex` (EAX, eight digits) and `power_off`. `putc` clobbers DX, `print_hex` ECX and EDX.
pub fn subroutines(a: &mut Asm) {
    a.label("putc");
    a.b(&[0x66, 0xBA, 0xF8, 0x03]); // mov dx, 0x3f8
    a.b(&[0xEE]); // out dx, al
    a.b(&[0xC3]);

    a.label("print_str");
    a.label("ps_loop");
    a.b(&[0xAC]); // lodsb
    a.b(&[0x84, 0xC0]); // test al, al
    a.j8(0x74, "ps_done");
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
    a.j8(0x75, "ph_loop");
    a.b(&[0xC3]);

    a.label("power_off");
    a.b(&[0x66, 0xBA, 0x08, 0x06]); // mov dx, 0x608
    a.b(&[0xB0, 0x34]); // mov al, 0x34
    a.b(&[0xEE]);
    a.label("park");
    a.b(&[0xF4]); // hlt
    a.j8(0xEB, "park");
}

pub fn newline(a: &mut Asm) {
    a.b(&[0xB0, b'\n']);
    a.call("putc");
}

/// `say(key)`, `mov eax, [addr]`, `print_hex`, newline.
pub fn show_mem(a: &mut Asm, key: &'static str, label: &'static str, addr: u32) {
    a.say(key, label);
    a.load_eax(addr);
    a.call("print_hex");
    newline(a);
}

/// Wraps `code` (which starts at the entry point) in an ELF32 file with a Multiboot header.
pub fn wrap(code: &[u8]) -> Vec<u8> {
    const HEADER_AT: usize = 84;
    const ENTRY_AT: usize = 96;
    let total = ENTRY_AT + code.len();
    let mut v = vec![0u8; total];
    v[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    v[4] = 1;
    v[5] = 1;
    v[6] = 1;
    v[16..18].copy_from_slice(&2u16.to_le_bytes());
    v[18..20].copy_from_slice(&3u16.to_le_bytes());
    v[20..24].copy_from_slice(&1u32.to_le_bytes());
    v[24..28].copy_from_slice(&(LOAD_ADDR + u32::try_from(ENTRY_AT).unwrap()).to_le_bytes());
    v[28..32].copy_from_slice(&52u32.to_le_bytes());
    v[40..42].copy_from_slice(&52u16.to_le_bytes());
    v[42..44].copy_from_slice(&32u16.to_le_bytes());
    v[44..46].copy_from_slice(&1u16.to_le_bytes());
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

/// The address the entry point runs at.
pub fn base() -> u32 {
    LOAD_ADDR + 96
}

/// Builds the kernel's own GDT (null, code16, flat code32, flat data, two IOAPIC-based data segments), loads it, reloads CS
/// and every data selector and sets a stack. EAX and EBX are lost (the Multiboot magic is not checked here).
pub fn flat_prologue(a: &mut Asm) {
    a.b(&[0xBC, 0x00, 0x00, 0x09, 0x00]); // mov esp, 0x90000
    let gdt: [(u32, u32); 6] = [
        (0, 0),
        (0x0000_FFFF, 0x0000_9A00), // 0x08 code16
        (0x0000_FFFF, 0x00CF_9A00), // 0x10 code32
        (0x0000_FFFF, 0x00CF_9200), // 0x18 data
        (0x0000_0FFF, 0xFE40_92C0), // 0x20 base FEC00000 limit 0xFFF, D/B set
        (0x0000_FFFF, 0xFE00_92C0), // 0x28 base FEC00000 limit 0xFFFF, 16-bit
    ];
    for (i, (lo, hi)) in gdt.iter().enumerate() {
        let at = GDT_AT + 8 * u32::try_from(i).unwrap();
        a.mov_mem32(at, *lo);
        a.mov_mem32(at + 4, *hi);
    }
    a.mov_mem32(GDT_AT + 0x40, 0x2F | ((GDT_AT & 0xFFFF) << 16));
    a.mov_mem32(GDT_AT + 0x44, GDT_AT >> 16);
    a.b(&[0x0F, 0x01, 0x15]).dw(GDT_AT + 0x40); // lgdt [..]
    a.b(&[0xEA]).abs32("flat_next");
    a.b(&SEL_CODE32.to_le_bytes()); // jmp far 0x10:flat_next
    a.label("flat_next");
    load_data_selectors(a);
}

/// `mov ax, 0x18; mov ds/es/ss/fs/gs, ax; mov esp, 0x90000`.
pub fn load_data_selectors(a: &mut Asm) {
    a.b(&[0x66, 0xB8]).b(&SEL_DATA.to_le_bytes());
    a.b(&[0x8E, 0xD8, 0x8E, 0xC0, 0x8E, 0xD0, 0x8E, 0xE0, 0x8E, 0xE8]);
    a.b(&[0xBC, 0x00, 0x00, 0x09, 0x00]);
}

/// Saves ECX, ESI, EDI and EFLAGS to the save area (32-bit code).
pub fn save_regs32(a: &mut Asm) {
    // The FS override (FS stays flat): a test may have left DS or ES on a window.
    a.b(&[0x64, 0x89, 0x0D]).dw(SAVE_AT);
    a.b(&[0x64, 0x89, 0x35]).dw(SAVE_AT + 4);
    a.b(&[0x64, 0x89, 0x3D]).dw(SAVE_AT + 8);
    a.b(&[0x9C, 0x58]); // pushfd; pop eax
    a.b(&[0x64, 0xA3]).dw(SAVE_AT + 12);
}

/// Prints the saved registers, then each `(key, label, address)` as a dword, then `END` and powers off.
pub fn epilogue(a: &mut Asm, dumps: &[(&'static str, &'static str, u32)]) {
    show_mem(a, "ecx=", "e_ecx", SAVE_AT);
    show_mem(a, "esi=", "e_esi", SAVE_AT + 4);
    show_mem(a, "edi=", "e_edi", SAVE_AT + 8);
    show_mem(a, "efl=", "e_efl", SAVE_AT + 12);
    for (key, label, addr) in dumps {
        show_mem(a, key, label, *addr);
    }
    a.say("END\n", "e_end");
    a.call("power_off");
}

/// A flat 32-bit kernel: the prologue, `S`, `body` (ending with the instruction under test), the register save, `post` (free
/// to clobber registers) and the epilogue.
pub fn pm_kernel(
    body: impl FnOnce(&mut Asm),
    post: impl FnOnce(&mut Asm),
    dumps: &[(&'static str, &'static str, u32)],
) -> Vec<u8> {
    let mut a = Asm::new(base());
    flat_prologue(&mut a);
    a.say("S\n", "s_start");
    body(&mut a);
    save_regs32(&mut a);
    post(&mut a);
    epilogue(&mut a, dumps);
    subroutines(&mut a);
    wrap(&a.finish())
}

/// A kernel that runs `rm_body` in real mode (after clearing `CR0.PE` with the segment caches `pm_pre` loaded kept) and comes back.
/// `pm_pre` runs in 32-bit code first (load `ES`/`DS` here). `rm_body` is 16-bit code at [`RM_AT`], entered with `SS:SP`
/// = 0:0x6000; it must not touch `ECX`/`ESI`/`EDI` after the instruction under test (they are saved for it).
pub fn rm_kernel(
    pm_pre: impl FnOnce(&mut Asm),
    rm_body: impl FnOnce(&mut Asm),
    post: impl FnOnce(&mut Asm),
    dumps: &[(&'static str, &'static str, u32)],
) -> Vec<u8> {
    let mut rm = Asm::new(RM_AT);
    // 16-bit protected mode (CS = code16): clear PE and far-jump to real mode.
    rm.b(&[0x0F, 0x20, 0xC0]); // mov eax, cr0
    rm.b(&[0x24, 0xFE]); // and al, 0xfe
    rm.b(&[0x0F, 0x22, 0xC0]); // mov cr0, eax
    rm.b(&[0xEA]).abs16("rm_real");
    rm.b(&0u16.to_le_bytes()); // jmp 0:rm_real
    rm.label("rm_real");
    rm.b(&[0x31, 0xC0, 0x8E, 0xD0, 0xBC, 0x00, 0x60]); // xor ax,ax; mov ss,ax; mov sp,0x6000
    rm_body(&mut rm);
    // save ECX, ESI, EDI, EFLAGS with 32-bit addressing
    rm.b(&[0x64, 0x67, 0x66, 0x89, 0x0D]).dw(SAVE_AT);
    rm.b(&[0x64, 0x67, 0x66, 0x89, 0x35]).dw(SAVE_AT + 4);
    rm.b(&[0x64, 0x67, 0x66, 0x89, 0x3D]).dw(SAVE_AT + 8);
    rm.b(&[0x66, 0x9C, 0x66, 0x58]); // pushfd; pop eax
    rm.b(&[0x64, 0x67, 0x66, 0xA3]).dw(SAVE_AT + 12); // mov [..], eax
    rm.b(&[0x0F, 0x20, 0xC0, 0x0C, 0x01, 0x0F, 0x22, 0xC0]); // set CR0.PE
    rm.b(&[0x64, 0x66, 0x67, 0xFF, 0x2D]).dw(SAVE_AT + 0x10); // jmp far [resume]
    let blob = rm.finish();
    let blob_len = u32::try_from(blob.len()).unwrap();

    let mut a = Asm::new(base());
    flat_prologue(&mut a);
    a.say("S\n", "s_start");
    // the resume vector: offset32 then selector16
    a.b(&[0xC7, 0x05]).dw(SAVE_AT + 0x10).abs32("resume");
    a.b(&[0x66, 0xC7, 0x05]).dw(SAVE_AT + 0x14);
    a.b(&SEL_CODE32.to_le_bytes());
    a.b(&[0xFC]); // cld
    a.mov_r_label(6, "rm_blob");
    a.mov_r(7, RM_AT);
    a.mov_r(1, blob_len);
    a.b(&[0xF3, 0xA4]); // rep movsb
    pm_pre(&mut a);
    a.b(&[0xEA]).dw(RM_AT);
    a.b(&SEL_CODE16.to_le_bytes()); // jmp far 0x08:RM_AT
    a.label("resume");
    load_data_selectors(&mut a);
    post(&mut a);
    epilogue(&mut a, dumps);
    subroutines(&mut a);
    a.blob("rm_blob", blob);
    wrap(&a.finish())
}

/// The value of the line `key` (for example `ecx=`) in a serial transcript, as hex.
pub fn field(text: &str, key: &str) -> Option<u32> {
    let line = text.lines().find(|l| l.starts_with(key))?;
    u32::from_str_radix(line[key.len()..].trim(), 16).ok()
}
