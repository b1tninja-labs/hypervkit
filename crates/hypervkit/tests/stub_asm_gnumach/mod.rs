//! The rehearsal kernel for the Hurd target: a hand-assembled Multiboot-1 ELF32 file that does, in order, what an early gnumach
//! is believed to do at boot (from memory, **unconfirmed**; no gnumach binary was available) and prints a line to COM1 after
//! each step. It is built with the assembler of `tests/stub_asm` (read-only, not edited). No binary is kept in the repository.
//!
//! Steps, each ending in a `STEP <name> OK` or `STEP <name> FAIL` line: the Multiboot magic and information structure
//! (flags, memory, command line, modules with their strings, memory map, loader name); CPUID; the CMOS memory bytes compared
//! with the information structure, and the RTC; the 8042 and the A20 gate (command 0xD1 and 0xDF, port 0x92, a wrap test 1 MiB
//! apart); both 8259s (ICW1 to ICW4, masks, IRR and ISR); PIT channel 0 (mode 2, about 100 Hz, a latched count that moves, the
//! read-back status); the kernel's own GDT; an IDT with exception stubs and the IRQ 0 gate; paging with an identity map and an
//! alias at 0xC0000000 and a jump into the alias; PIT interrupts through vector 0x20 with `sti` and `hlt`; PCI configuration
//! mechanism #1 on bus 0; COM1 line status and register probes; a scan for the MP floating pointer and the ACPI RSDP; and the
//! power-off write.

#![allow(dead_code)] // each test target uses some of these

use crate::stub_asm::{Asm, EXPECTED_EAX, base, newline, subroutines, wrap};
use std::sync::atomic::{AtomicU32, Ordering};

/// Scratch variables, in guest RAM above the kernel and below the end of the identity map (16 MiB).
pub const V: u32 = 0x40_0000;
pub const V_INFO: u32 = V;
pub const V_FAIL: u32 = V + 0x04;
pub const V_TICKS: u32 = V + 0x08;
pub const V_TSC_LAST: u32 = V + 0x0C;
pub const V_TSC_FIRST: u32 = V + 0x10;
pub const V_TMP: u32 = V + 0x14;
pub const V_CNT: u32 = V + 0x18;
pub const V_PTR: u32 = V + 0x1C;
pub const V_TOT: u32 = V + 0x20;
pub const V_CL: u32 = V + 0x24;
pub const V_CE: u32 = V + 0x28;
pub const V_C3: u32 = V + 0x2C;
pub const V_CH: u32 = V + 0x30;
pub const V_P2: u32 = V + 0x34;
pub const V_POLLS: u32 = V + 0x38;
pub const V_T2: u32 = V + 0x3C;
pub const V_T3: u32 = V + 0x40;
pub const V_DEV: u32 = V + 0x44;
pub const V_PCIN: u32 = V + 0x48;

/// The kernel's own tables, in low memory the Multiboot loader does not use.
pub const GDT_AT: u32 = 0x7_4000;
pub const IDT_AT: u32 = 0x7_5000;
pub const PD_AT: u32 = 0x7_6000;
pub const PT_AT: u32 = 0x7_7000;
pub const PTR_AT: u32 = 0x7_C000;
/// The two words 1 MiB apart of the A20 wrap test.
pub const WRAP_LOW: u32 = 0x4000;
pub const WRAP_HIGH: u32 = 0x10_4000;
/// Where the alias of the identity map starts.
pub const HIGH: u32 = 0xC000_0000;
/// The count the tick wait reaches (the first tick starts the clock, so this is `TICKS_WANT - 1` intervals).
pub const TICKS_WANT: u8 = 11;
/// PIT channel 0 reload value: 1193182 Hz / 11932 = 99.9985 Hz.
pub const PIT_RELOAD: u16 = 11932;
/// The number of exception and interrupt stubs (vectors 0 to 0x2F), each [`STUB_SIZE`] bytes.
pub const STUBS: u8 = 0x30;
pub const STUB_SIZE: usize = 8;

/// A deliberate defect in the kernel, to show that the checks of the tests can fail.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mutation {
    None,
    /// ICW2 of the master 8259 is 0x30 instead of 0x20: IRQ 0 arrives at a vector with no gate.
    WrongIcw2,
    /// The master mask written before `sti` is 0xFF (IRQ 0 stays masked) instead of 0xFE.
    WrongMask,
    /// The tick handler never sends the end-of-interrupt: the 8259 holds back every tick after the first.
    NoEoi,
    /// The PIT is programmed in the wrong channel: control word 0x74 (channel 1) instead of 0x34.
    WrongPitChannel,
}

fn uniq(prefix: &str) -> &'static str {
    static N: AtomicU32 = AtomicU32::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    Box::leak(format!("{prefix}{n}").into_boxed_str())
}

fn leak(text: &str) -> &'static str {
    Box::leak(text.to_owned().into_boxed_str())
}

/// `mov esi, text; call print_str`.
fn say(a: &mut Asm, text: &str) {
    a.say(leak(text), uniq("s"));
}

fn sp(a: &mut Asm) {
    a.b(&[0xB0, b' ']).call("putc");
}

fn hex(a: &mut Asm) {
    a.call("print_hex");
}

/// `say(key); mov eax,[addr]; print_hex; newline`.
fn show(a: &mut Asm, key: &str, addr: u32) {
    say(a, key);
    a.load_eax(addr);
    hex(a);
    newline(a);
}

/// `say(key); in al, port; movzx eax, al; print_hex; newline`.
fn show_in(a: &mut Asm, key: &str, port: u8) {
    say(a, key);
    in_al(a, port);
    hex(a);
    newline(a);
}

/// `say(key); mov al, reg; call cmos_rd; print_hex; newline`.
fn show_cmos(a: &mut Asm, key: &str, reg: u8) {
    say(a, key);
    a.b(&[0xB0, reg]).call("cmos_rd");
    hex(a);
    newline(a);
}

fn out_imm(a: &mut Asm, port: u8, value: u8) {
    a.b(&[0xB0, value, 0xE6, port]);
}

/// `in al, port; movzx eax, al`.
fn in_al(a: &mut Asm, port: u8) {
    a.b(&[0xE4, port, 0x0F, 0xB6, 0xC0]);
}

fn mov_edx_abs(a: &mut Asm, addr: u32) {
    a.b(&[0x8B, 0x15]).dw(addr);
}

fn mov_abs_eax(a: &mut Asm, addr: u32) {
    a.store_eax(addr);
}

fn mov_abs_edx(a: &mut Asm, addr: u32) {
    a.b(&[0x89, 0x15]).dw(addr);
}

fn mov_abs_ecx(a: &mut Asm, addr: u32) {
    a.b(&[0x89, 0x0D]).dw(addr);
}

fn mov_abs_ebx(a: &mut Asm, addr: u32) {
    a.b(&[0x89, 0x1D]).dw(addr);
}

fn inc_abs(a: &mut Asm, addr: u32) {
    a.b(&[0xFF, 0x05]).dw(addr);
}

fn dec_abs(a: &mut Asm, addr: u32) {
    a.b(&[0xFF, 0x0D]).dw(addr);
}

fn add_abs_imm8(a: &mut Asm, addr: u32, v: u8) {
    a.b(&[0x83, 0x05]).dw(addr).b(&[v]);
}

fn cmp_abs_imm8(a: &mut Asm, addr: u32, v: u8) {
    a.b(&[0x83, 0x3D]).dw(addr).b(&[v]);
}

fn mov_eax_edx_disp(a: &mut Asm, disp: u8) {
    a.b(&[0x8B, 0x42, disp]);
}

fn mov_esi_edx_disp(a: &mut Asm, disp: u8) {
    a.b(&[0x8B, 0x72, disp]);
}

fn and_eax(a: &mut Asm, imm: u32) {
    a.b(&[0x25]).dw(imm);
}

fn or_eax(a: &mut Asm, imm: u32) {
    a.b(&[0x0D]).dw(imm);
}

fn cmp_eax(a: &mut Asm, imm: u32) {
    a.b(&[0x3D]).dw(imm);
}

/// `sete al; movzx eax, al`.
fn sete(a: &mut Asm) {
    a.b(&[0x0F, 0x94, 0xC0, 0x0F, 0xB6, 0xC0]);
}

/// `setne al; movzx eax, al`.
fn setne(a: &mut Asm) {
    a.b(&[0x0F, 0x95, 0xC0, 0x0F, 0xB6, 0xC0]);
}

/// `setbe al; movzx eax, al`.
fn setbe(a: &mut Asm) {
    a.b(&[0x0F, 0x96, 0xC0, 0x0F, 0xB6, 0xC0]);
}

/// The step report: EAX is the pass flag (non-zero passes).
fn step(a: &mut Asm, name: &str) {
    let label = uniq("n");
    a.blob(label, [name.as_bytes(), &[0]].concat());
    a.mov_r_label(6, label).call("report");
}

fn out_dx8(a: &mut Asm, port: u16, value: u8) {
    a.b(&[0x66, 0xBA]).b(&port.to_le_bytes());
    a.b(&[0xB0, value, 0xEE]);
}

/// `mov dx, port; in al, dx; movzx eax, al`.
fn in_dx8(a: &mut Asm, port: u16) {
    a.b(&[0x66, 0xBA]).b(&port.to_le_bytes());
    a.b(&[0xEC, 0x0F, 0xB6, 0xC0]);
}

fn out_dx32(a: &mut Asm, port: u16) {
    a.b(&[0x66, 0xBA]).b(&port.to_le_bytes());
    a.b(&[0xEF]); // out dx, eax
}

fn in_dx32(a: &mut Asm, port: u16) {
    a.b(&[0x66, 0xBA]).b(&port.to_le_bytes());
    a.b(&[0xED]); // in eax, dx
}

/// Everything after the entry point that is a subroutine of the kernel.
#[allow(clippy::too_many_lines)] // one straight list of routines
fn local_subroutines(a: &mut Asm) {
    // report: EAX pass flag, ESI the NUL-terminated name.
    a.blob("r_step", b"STEP \0".to_vec());
    a.blob("r_ok", b" OK\n\0".to_vec());
    a.blob("r_fail", b" FAIL\n\0".to_vec());
    a.label("report");
    a.b(&[0x50, 0x56]); // push eax; push esi
    a.mov_r_label(6, "r_step").call("print_str");
    a.b(&[0x5E]).call("print_str"); // pop esi
    a.b(&[0x58, 0x85, 0xC0]); // pop eax; test eax, eax
    a.j8(0x74, "rep_fail");
    a.mov_r_label(6, "r_ok").call("print_str");
    a.b(&[0xC3]);
    a.label("rep_fail");
    inc_abs(a, V_FAIL);
    a.mov_r_label(6, "r_fail").call("print_str");
    a.b(&[0xC3]);

    // cmos_rd: AL = register; returns EAX = the byte.
    a.label("cmos_rd");
    a.b(&[0xE6, 0x70, 0xE4, 0x71, 0x0F, 0xB6, 0xC0, 0xC3]);

    // cmos_w16: AL = low register; the next one is the high byte; EAX = the 16-bit value.
    a.label("cmos_w16");
    a.b(&[0x50]); // push eax
    a.call("cmos_rd");
    mov_abs_eax(a, V_TMP);
    a.b(&[0x58, 0xFE, 0xC0]); // pop eax; inc al
    a.call("cmos_rd");
    a.b(&[0xC1, 0xE0, 0x08, 0x0B, 0x05]).dw(V_TMP); // shl eax,8; or eax,[V_TMP]
    a.b(&[0xC3]);

    // count_args: ESI the command line; EAX the number of space-separated words.
    a.label("count_args");
    a.b(&[0x31, 0xC9, 0x31, 0xD2]); // xor ecx,ecx; xor edx,edx
    a.label("ca_l");
    a.b(&[0xAC, 0x84, 0xC0]); // lodsb; test al,al
    a.j8(0x74, "ca_done");
    a.b(&[0x3C, 0x20]); // cmp al,' '
    a.j8(0x74, "ca_sp");
    a.b(&[0x85, 0xD2]); // test edx,edx
    a.j8(0x75, "ca_l");
    a.b(&[0x41, 0xBA, 1, 0, 0, 0]); // inc ecx; mov edx,1
    a.j8(0xEB, "ca_l");
    a.label("ca_sp");
    a.b(&[0x31, 0xD2]);
    a.j8(0xEB, "ca_l");
    a.label("ca_done");
    a.b(&[0x89, 0xC8, 0xC3]); // mov eax,ecx; ret

    // mod_one: one module entry at [V_PTR].
    a.label("mod_one");
    say(a, "mod ");
    mov_edx_abs(a, V_PTR);
    a.b(&[0x8B, 0x02]);
    hex(a);
    sp(a);
    mov_edx_abs(a, V_PTR);
    mov_eax_edx_disp(a, 4);
    hex(a);
    sp(a);
    mov_edx_abs(a, V_PTR);
    mov_esi_edx_disp(a, 8);
    a.call("print_str");
    newline(a);
    a.b(&[0xC3]);

    // mm_one: one memory map entry at [V_PTR]; counts it and adds its length when its type is 1.
    a.label("mm_one");
    say(a, "mm ");
    mov_edx_abs(a, V_PTR);
    mov_eax_edx_disp(a, 4);
    hex(a);
    sp(a);
    mov_edx_abs(a, V_PTR);
    mov_eax_edx_disp(a, 12);
    hex(a);
    sp(a);
    mov_edx_abs(a, V_PTR);
    mov_eax_edx_disp(a, 20);
    hex(a);
    newline(a);
    mov_edx_abs(a, V_PTR);
    a.b(&[0x83, 0x7A, 0x14, 0x01]); // cmp dword [edx+20], 1
    a.j8(0x75, "mm_skip");
    mov_eax_edx_disp(a, 12);
    a.b(&[0x01, 0x05]).dw(V_TOT); // add [V_TOT], eax
    a.label("mm_skip");
    inc_abs(a, V_CNT);
    mov_edx_abs(a, V_PTR);
    a.b(&[0x8B, 0x02, 0x83, 0xC0, 0x04]); // mov eax,[edx]; add eax,4
    a.b(&[0x01, 0x05]).dw(V_PTR); // add [V_PTR], eax
    a.b(&[0xC3]);

    // kbd_wait_ibf: EAX = 1 when the 8042 input buffer became empty within 65536 reads, else 0.
    a.label("kbd_wait_ibf");
    a.mov_r(1, 0x1_0000);
    a.label("kwi_l");
    a.b(&[0xE4, 0x64, 0xA8, 0x02]);
    a.j8(0x74, "kwi_ok");
    a.b(&[0x49]);
    a.j8(0x75, "kwi_l");
    a.b(&[0x31, 0xC0, 0xC3]);
    a.label("kwi_ok");
    a.b(&[0xB8, 1, 0, 0, 0, 0xC3]);

    // kbd_wait_obf: EAX = 1 when the 8042 output buffer filled within 65536 reads, else 0.
    a.label("kbd_wait_obf");
    a.mov_r(1, 0x1_0000);
    a.label("kwo_l");
    a.b(&[0xE4, 0x64, 0xA8, 0x01]);
    a.j8(0x75, "kwo_ok");
    a.b(&[0x49]);
    a.j8(0x75, "kwo_l");
    a.b(&[0x31, 0xC0, 0xC3]);
    a.label("kwo_ok");
    a.b(&[0xB8, 1, 0, 0, 0, 0xC3]);

    // pit_read: latch channel 0 and read the 16-bit count into EAX.
    a.label("pit_read");
    a.b(&[0xB0, 0x00, 0xE6, 0x43, 0xE4, 0x40, 0x0F, 0xB6, 0xD0]); // latch; in al,0x40; movzx edx,al
    a.b(&[
        0xE4, 0x40, 0x0F, 0xB6, 0xC0, 0xC1, 0xE0, 0x08, 0x09, 0xD0, 0xC3,
    ]);

    // pci_one: probe bus 0 device [V_DEV], function 0.
    a.label("pci_one");
    a.load_eax(V_DEV);
    a.b(&[0xC1, 0xE0, 0x0B]); // shl eax, 11
    or_eax(a, 0x8000_0000);
    out_dx32(a, 0xCF8);
    in_dx32(a, 0xCFC);
    mov_abs_eax(a, V_TMP);
    and_eax(a, 0xFFFF);
    cmp_eax(a, 0xFFFF);
    a.j8(0x74, "pci_none");
    inc_abs(a, V_PCIN);
    say(a, "pci ");
    a.load_eax(V_DEV);
    hex(a);
    sp(a);
    a.load_eax(V_TMP);
    hex(a);
    sp(a);
    a.load_eax(V_DEV);
    a.b(&[0xC1, 0xE0, 0x0B]);
    or_eax(a, 0x8000_0008);
    out_dx32(a, 0xCF8);
    in_dx32(a, 0xCFC);
    hex(a);
    newline(a);
    a.label("pci_none");
    a.b(&[0xC3]);

    // scan: ESI the start, EDI the dword to find, up to 1 MiB, 16-byte steps; EAX = the address or 0.
    a.label("scan");
    a.label("sc_l");
    a.b(&[0x39, 0x3E]); // cmp [esi], edi
    a.j8(0x74, "sc_found");
    a.b(&[0x83, 0xC6, 0x10, 0x81, 0xFE]).dw(0x10_0000); // add esi,16; cmp esi,1 MiB
    a.j8(0x72, "sc_l");
    a.b(&[0x31, 0xC0, 0xC3]);
    a.label("sc_found");
    a.b(&[0x89, 0xF0, 0xC3]);

    // exc_common: reached by `call` from a stub that pushed the vector; prints it and the next two stack words, then powers off.
    a.label("exc_common");
    a.b(&[0x58, 0x58]); // pop eax (the stub's return address); pop eax (the vector)
    mov_abs_eax(a, V_TOT);
    a.b(&[0x8B, 0x14, 0x24]); // mov edx, [esp]
    mov_abs_edx(a, V_TMP);
    a.b(&[0x8B, 0x54, 0x24, 0x04]); // mov edx, [esp+4]
    mov_abs_edx(a, V_CNT);
    a.mov_r(4, 0x9_0000);
    say(a, "EXC\n");
    show(a, "vec=", V_TOT);
    show(a, "s0=", V_TMP);
    show(a, "s1=", V_CNT);
    a.call("power_off");
}

/// The 8-byte stubs of vectors 0 to 0x2F: `push imm8; call exc_common; nop`.
fn stub_table(a: &mut Asm) {
    a.label("stubs");
    for v in 0..STUBS {
        a.b(&[0x6A, v]).call("exc_common");
        a.b(&[0x90]);
    }
}

/// Builds the kernel; see the module documentation.
pub fn kernel(m: Mutation) -> Vec<u8> {
    kernel_with(m, TICKS_WANT)
}

/// The base of the array that holds the TSC value of every tick (one dword per tick).
pub const V_TSC_ARRAY: u32 = V + 0x100;

/// Builds the kernel and waits for `want` PIT interrupts instead of [`TICKS_WANT`] (at most 255).
pub fn kernel_with(m: Mutation, want: u8) -> Vec<u8> {
    build(m, want, false)
}

/// The kernel with a calibration after the tick wait: it counts the PIT interrupts between two successive changes of the RTC's
/// seconds register (one second of the host's wall clock) and prints them as `ticks_per_s=`.
pub fn kernel_rate() -> Vec<u8> {
    build(Mutation::None, TICKS_WANT, true)
}

#[allow(clippy::too_many_lines)] // one straight list of boot steps
fn build(m: Mutation, want: u8, rate: bool) -> Vec<u8> {
    let mut a = Asm::new(base());
    let icw2 = if m == Mutation::WrongIcw2 { 0x30 } else { 0x20 };
    let tick_mask = if m == Mutation::WrongMask { 0xFF } else { 0xFE };
    let pit_control = if m == Mutation::WrongPitChannel {
        0x74
    } else {
        0x34
    };

    // The magic, then a stack of our own.
    a.b(&[0x3D]).dw(EXPECTED_EAX);
    a.jcc32(0x85, "bad_magic");
    mov_abs_ebx(&mut a, V_INFO);
    a.mov_r(4, 0x9_0000); // mov esp, 0x90000
    a.b(&[0xFC]); // cld
    say(&mut a, "HURD-REHEARSAL\n");

    // ---- STEP multiboot ----
    show_in_info(&mut a, "flags=", 0, false);
    show_in_info(&mut a, "mem_lower=", 4, false);
    show_in_info(&mut a, "mem_upper=", 8, false);
    say(&mut a, "cmdline=");
    mov_edx_abs(&mut a, V_INFO);
    mov_esi_edx_disp(&mut a, 16);
    a.call("print_str");
    newline(&mut a);
    mov_edx_abs(&mut a, V_INFO);
    mov_esi_edx_disp(&mut a, 16);
    a.call("count_args");
    mov_abs_eax(&mut a, V_TMP);
    show(&mut a, "args=", V_TMP);
    // modules
    show_in_info(&mut a, "mods=", 20, false);
    mov_edx_abs(&mut a, V_INFO);
    mov_eax_edx_disp(&mut a, 20);
    mov_abs_eax(&mut a, V_CNT);
    mov_eax_edx_disp(&mut a, 24);
    mov_abs_eax(&mut a, V_PTR);
    a.label("ml");
    cmp_abs_imm8(&mut a, V_CNT, 0);
    a.j8(0x74, "md");
    a.call("mod_one");
    add_abs_imm8(&mut a, V_PTR, 16);
    dec_abs(&mut a, V_CNT);
    a.j8(0xEB, "ml");
    a.label("md");
    // memory map
    mov_edx_abs(&mut a, V_INFO);
    mov_eax_edx_disp(&mut a, 48);
    mov_abs_eax(&mut a, V_PTR);
    a.b(&[0x03, 0x42, 44]); // add eax, [edx+44]
    mov_abs_eax(&mut a, V_TMP);
    a.b(&[0x31, 0xC0]);
    mov_abs_eax(&mut a, V_CNT);
    mov_abs_eax(&mut a, V_TOT);
    a.label("mml");
    mov_edx_abs(&mut a, V_PTR);
    a.b(&[0x3B, 0x15]).dw(V_TMP); // cmp edx, [V_TMP]
    a.j8(0x73, "mmd");
    a.call("mm_one");
    a.j8(0xEB, "mml");
    a.label("mmd");
    show(&mut a, "mmaps=", V_CNT);
    show(&mut a, "mmavail=", V_TOT);
    say(&mut a, "loader=");
    mov_edx_abs(&mut a, V_INFO);
    mov_esi_edx_disp(&mut a, 64);
    a.call("print_str");
    newline(&mut a);
    // pass: flags has memory, command line, modules and a memory map; magic and the GRUB-style "bit 9" loader name too
    mov_edx_abs(&mut a, V_INFO);
    a.b(&[0x8B, 0x02]);
    and_eax(&mut a, 0x24D);
    cmp_eax(&mut a, 0x24D);
    sete(&mut a);
    step(&mut a, "multiboot");

    // ---- STEP cpuid ----
    a.b(&[0x31, 0xC0, 0x0F, 0xA2]); // xor eax,eax; cpuid
    mov_abs_ebx(&mut a, V_TMP);
    mov_abs_edx(&mut a, V_CNT);
    mov_abs_ecx(&mut a, V_TOT);
    show(&mut a, "cpu0b=", V_TMP);
    show(&mut a, "cpu0d=", V_CNT);
    show(&mut a, "cpu0c=", V_TOT);
    a.mov_r(0, 1);
    a.b(&[0x0F, 0xA2]); // cpuid(1)
    mov_abs_ebx(&mut a, V_TMP);
    mov_abs_edx(&mut a, V_CNT);
    mov_abs_ecx(&mut a, V_TOT);
    show(&mut a, "cpu1b=", V_TMP);
    show(&mut a, "cpu1d=", V_CNT);
    show(&mut a, "cpu1c=", V_TOT);
    a.load_eax(V_CNT);
    a.b(&[0x83, 0xE0, 0x11, 0x83, 0xF8, 0x11]); // FPU and TSC
    sete(&mut a);
    step(&mut a, "cpuid");

    // ---- STEP cmos ----
    a.b(&[0xB0, 0x15]).call("cmos_w16");
    mov_abs_eax(&mut a, V_CL);
    a.b(&[0xB0, 0x17]).call("cmos_w16");
    mov_abs_eax(&mut a, V_CE);
    a.b(&[0xB0, 0x30]).call("cmos_w16");
    mov_abs_eax(&mut a, V_C3);
    a.b(&[0xB0, 0x34]).call("cmos_w16");
    mov_abs_eax(&mut a, V_CH);
    show(&mut a, "cmos_base=", V_CL);
    show(&mut a, "cmos_ext=", V_CE);
    show(&mut a, "cmos_ext2=", V_C3);
    show(&mut a, "cmos_hi64k=", V_CH);
    // The CMOS says 640 KiB; the information structure may stop at the reserved EBDA page (a PC's differ by 1 KiB or so):
    // the CMOS value is at least mem_lower and at most 4 KiB more.
    mov_edx_abs(&mut a, V_INFO);
    a.load_eax(V_CL);
    a.b(&[0x2B, 0x42, 4]); // sub eax, [edx+4]
    cmp_eax(&mut a, 4);
    setbe(&mut a);
    step(&mut a, "cmos_base");
    mov_edx_abs(&mut a, V_INFO);
    mov_eax_edx_disp(&mut a, 8);
    cmp_eax(&mut a, 0xFFFF);
    a.j8(0x76, "ce_ok"); // jbe
    a.mov_r(0, 0xFFFF);
    a.label("ce_ok");
    a.b(&[0x3B, 0x05]).dw(V_CE);
    sete(&mut a);
    step(&mut a, "cmos_ext");
    // The RTC: wait (bounded) for the update-in-progress bit to clear, then read the fields.
    a.mov_r(1, 0x10_0000);
    a.label("ru");
    a.b(&[0xB0, 0x0A, 0xE6, 0x70, 0xE4, 0x71, 0xA8, 0x80]);
    a.j8(0x74, "rok");
    a.b(&[0x49]);
    a.j8(0x75, "ru");
    a.label("rok");
    show_cmos(&mut a, "rtc_b=", 0x0B);
    show_cmos(&mut a, "rtc_sec=", 0x00);
    show_cmos(&mut a, "rtc_min=", 0x02);
    show_cmos(&mut a, "rtc_hour=", 0x04);
    show_cmos(&mut a, "rtc_day=", 0x07);
    show_cmos(&mut a, "rtc_mon=", 0x08);
    show_cmos(&mut a, "rtc_year=", 0x09);

    // ---- STEP kbc / A20 ----
    show_in(&mut a, "kbst=", 0x64);
    out_imm(&mut a, 0x64, 0xAA);
    a.call("kbd_wait_ibf");
    a.call("kbd_wait_obf");
    mov_abs_eax(&mut a, V_CNT);
    in_al(&mut a, 0x60);
    mov_abs_eax(&mut a, V_TOT);
    show(&mut a, "kaa=", V_TOT);
    show(&mut a, "kaa_obf=", V_CNT);
    a.load_eax(V_TOT);
    cmp_eax(&mut a, 0x55);
    sete(&mut a);
    step(&mut a, "kbc_selftest");
    a.call("kbd_wait_ibf");
    mov_abs_eax(&mut a, V_TMP);
    out_imm(&mut a, 0x64, 0xD1);
    a.call("kbd_wait_ibf");
    out_imm(&mut a, 0x60, 0xDF);
    a.call("kbd_wait_ibf");
    out_imm(&mut a, 0x64, 0xD0);
    a.call("kbd_wait_obf");
    mov_abs_eax(&mut a, V_CNT);
    in_al(&mut a, 0x60);
    mov_abs_eax(&mut a, V_TOT);
    show(&mut a, "kibf=", V_TMP);
    show(&mut a, "kobf=", V_CNT);
    show(&mut a, "kd0=", V_TOT);
    a.load_eax(V_TOT);
    and_eax(&mut a, 2);
    a.b(&[0xC1, 0xE8, 0x01, 0x23, 0x05]).dw(V_TMP); // shr eax,1; and eax,[V_TMP]
    step(&mut a, "a20_8042");
    show_in(&mut a, "p92=", 0x92);
    in_al(&mut a, 0x92);
    and_eax(&mut a, 2);
    a.b(&[0xC1, 0xE8, 0x01]);
    step(&mut a, "a20_port92");
    a.mov_mem32(WRAP_LOW, 0x1111_1111);
    a.mov_mem32(WRAP_HIGH, 0x2222_2222);
    show(&mut a, "wrap=", WRAP_LOW);
    a.load_eax(WRAP_LOW);
    cmp_eax(&mut a, 0x1111_1111);
    sete(&mut a);
    step(&mut a, "a20_wrap");

    // ---- STEP 8259 ----
    for (port, value) in [
        (0x20, 0x11),
        (0x21, icw2),
        (0x21, 0x04),
        (0x21, 0x01),
        (0xA0, 0x11),
        (0xA1, 0x28),
        (0xA1, 0x02),
        (0xA1, 0x01),
        (0x21, 0xFF),
        (0xA1, 0xFF),
    ] {
        out_imm(&mut a, port, value);
    }
    in_al(&mut a, 0x21);
    a.b(&[0xC1, 0xE0, 0x08]);
    mov_abs_eax(&mut a, V_TMP);
    in_al(&mut a, 0xA1);
    a.b(&[0x0B, 0x05]).dw(V_TMP);
    mov_abs_eax(&mut a, V_TMP);
    show(&mut a, "imr=", V_TMP);
    a.load_eax(V_TMP);
    cmp_eax(&mut a, 0xFFFF);
    sete(&mut a);
    step(&mut a, "pic_masks");
    out_imm(&mut a, 0x20, 0x0A);
    in_al(&mut a, 0x20);
    mov_abs_eax(&mut a, V_TMP);
    out_imm(&mut a, 0x20, 0x0B);
    in_al(&mut a, 0x20);
    mov_abs_eax(&mut a, V_CNT);
    show(&mut a, "irr=", V_TMP);
    show(&mut a, "isr=", V_CNT);
    a.load_eax(V_TMP);
    a.b(&[0x0B, 0x05]).dw(V_CNT);
    sete(&mut a);
    step(&mut a, "pic_idle");

    // ---- STEP PIT ----
    out_imm(&mut a, 0x43, pit_control);
    out_imm(&mut a, 0x40, PIT_RELOAD.to_le_bytes()[0]);
    out_imm(&mut a, 0x40, PIT_RELOAD.to_le_bytes()[1]);
    out_imm(&mut a, 0x43, 0xE2); // read-back: status of channel 0
    in_al(&mut a, 0x40);
    mov_abs_eax(&mut a, V_T2);
    a.call("pit_read");
    mov_abs_eax(&mut a, V_TMP);
    a.b(&[0x31, 0xC0]);
    mov_abs_eax(&mut a, V_POLLS);
    a.label("pl");
    a.call("pit_read");
    a.b(&[0x3B, 0x05]).dw(V_TMP);
    a.j8(0x75, "pd");
    inc_abs(&mut a, V_POLLS);
    a.load_eax(V_POLLS);
    cmp_eax(&mut a, 0x4_0000);
    a.j8(0x72, "pl");
    a.b(&[0xA1]).dw(V_TMP); // the count never moved: EAX = the first value again
    a.label("pd");
    mov_abs_eax(&mut a, V_P2);
    show(&mut a, "pitst=", V_T2);
    show(&mut a, "pit1=", V_TMP);
    show(&mut a, "pit2=", V_P2);
    show(&mut a, "pitpolls=", V_POLLS);
    a.load_eax(V_TMP);
    a.b(&[0x3B, 0x05]).dw(V_P2);
    setne(&mut a);
    a.b(&[0x89, 0xC2]); // mov edx, eax
    a.load_eax(V_TMP);
    cmp_eax(&mut a, u32::from(PIT_RELOAD));
    setbe(&mut a);
    a.b(&[0x21, 0xC2]); // and edx, eax
    a.load_eax(V_P2);
    cmp_eax(&mut a, u32::from(PIT_RELOAD));
    setbe(&mut a);
    a.b(&[0x21, 0xD0]); // and eax, edx
    step(&mut a, "pit_count_moves");
    a.load_eax(V_T2);
    and_eax(&mut a, 0x3F);
    cmp_eax(&mut a, 0x34);
    sete(&mut a);
    step(&mut a, "pit_status");
    // Port 0x61 bit 4 (the refresh toggle) must change within a bounded number of reads: delay loops wait for it.
    in_al(&mut a, 0x61);
    and_eax(&mut a, 0x10);
    mov_abs_eax(&mut a, V_T3);
    a.mov_r(1, 0x1_0000);
    a.label("rf_l");
    in_al(&mut a, 0x61);
    and_eax(&mut a, 0x10);
    a.b(&[0x3B, 0x05]).dw(V_T3);
    a.j8(0x75, "rf_d");
    a.b(&[0x49]);
    a.j8(0x75, "rf_l");
    a.label("rf_d");
    mov_abs_ecx(&mut a, V_TOT);
    show(&mut a, "refresh_left=", V_TOT);
    a.load_eax(V_TOT); // not ECX: print_hex uses it
    a.b(&[0x85, 0xC0]); // test eax, eax
    setne(&mut a);
    step(&mut a, "port61_refresh_toggles");
    // PIT channel 2, mode 0, about 10 ms (the gate on, the speaker off): OUT (port 0x61 bit 5) must go high.
    out_imm(&mut a, 0x61, 0x01);
    out_imm(&mut a, 0x43, 0xB0);
    out_imm(&mut a, 0x42, PIT_RELOAD.to_le_bytes()[0]);
    out_imm(&mut a, 0x42, PIT_RELOAD.to_le_bytes()[1]);
    a.mov_r(1, 0x4_0000);
    a.label("p2_l");
    a.b(&[0xE4, 0x61, 0xA8, 0x20]);
    a.j8(0x75, "p2_d");
    a.b(&[0x49]);
    a.j8(0x75, "p2_l");
    a.label("p2_d");
    mov_abs_ecx(&mut a, V_TOT);
    show(&mut a, "pit2_left=", V_TOT);
    a.load_eax(V_TOT);
    a.b(&[0x85, 0xC0]);
    setne(&mut a);
    step(&mut a, "pit2_oneshot");

    // ---- STEP GDT ----
    for (i, (lo, hi)) in [
        (0u32, 0u32),
        (0x0000_FFFF, 0x00CF_9A00),
        (0x0000_FFFF, 0x00CF_9200),
    ]
    .iter()
    .enumerate()
    {
        let at = GDT_AT + 8 * u32::try_from(i).unwrap();
        a.mov_mem32(at, *lo);
        a.mov_mem32(at + 4, *hi);
    }
    a.mov_mem32(PTR_AT, 0x17 | ((GDT_AT & 0xFFFF) << 16));
    a.mov_mem32(PTR_AT + 4, GDT_AT >> 16);
    a.b(&[0x0F, 0x01, 0x15]).dw(PTR_AT); // lgdt
    a.b(&[0xEA]).abs32("gdt_next");
    a.b(&0x08u16.to_le_bytes());
    a.label("gdt_next");
    a.b(&[0x66, 0xB8, 0x10, 0x00]); // mov ax, 0x10
    a.b(&[0x8E, 0xD8, 0x8E, 0xC0, 0x8E, 0xD0, 0x8E, 0xE0, 0x8E, 0xE8]);
    a.mov_r(4, 0x9_0000);
    a.b(&[0x8C, 0xC8]); // mov eax, cs
    and_eax(&mut a, 0xFFFF);
    mov_abs_eax(&mut a, V_TMP);
    a.b(&[0x8C, 0xD8]); // mov eax, ds
    and_eax(&mut a, 0xFFFF);
    mov_abs_eax(&mut a, V_CNT);
    show(&mut a, "cs=", V_TMP);
    show(&mut a, "ds=", V_CNT);
    a.load_eax(V_TMP);
    cmp_eax(&mut a, 0x08);
    sete(&mut a);
    a.b(&[0x89, 0xC2]);
    a.load_eax(V_CNT);
    cmp_eax(&mut a, 0x10);
    sete(&mut a);
    a.b(&[0x21, 0xD0]);
    step(&mut a, "gdt");

    // ---- STEP IDT ----
    a.mov_r(7, IDT_AT); // edi
    a.mov_r_label(6, "stubs");
    a.b(&[0x81, 0xC6]).dw(HIGH); // add esi, 0xC0000000
    a.mov_r(1, u32::from(STUBS));
    a.label("idt_l");
    a.b(&[0x89, 0xF0]); // mov eax, esi
    and_eax(&mut a, 0xFFFF);
    or_eax(&mut a, 0x0008_0000);
    a.b(&[0xAB]); // stosd
    a.b(&[0x89, 0xF0]);
    and_eax(&mut a, 0xFFFF_0000);
    or_eax(&mut a, 0x0000_8E00);
    a.b(&[0xAB]);
    a.b(&[0x83, 0xC6, u8::try_from(STUB_SIZE).unwrap(), 0x49]); // add esi, 8; dec ecx
    a.j8(0x75, "idt_l");
    a.mov_r_label(0, "isr");
    a.b(&[0x05]).dw(HIGH); // add eax, 0xC0000000
    a.b(&[0x89, 0xC2]); // mov edx, eax
    and_eax(&mut a, 0xFFFF);
    or_eax(&mut a, 0x0008_0000);
    mov_abs_eax(&mut a, IDT_AT + 0x20 * 8);
    a.b(&[0x89, 0xD0]); // mov eax, edx
    and_eax(&mut a, 0xFFFF_0000);
    or_eax(&mut a, 0x0000_8E00);
    mov_abs_eax(&mut a, IDT_AT + 0x20 * 8 + 4);
    a.mov_mem32(
        PTR_AT + 8,
        (u32::from(STUBS) * 8 - 1) | ((IDT_AT & 0xFFFF) << 16),
    );
    a.mov_mem32(PTR_AT + 12, IDT_AT >> 16);
    a.b(&[0x0F, 0x01, 0x1D]).dw(PTR_AT + 8); // lidt
    show(&mut a, "idt0=", IDT_AT + 0x20 * 8);
    show(&mut a, "idt1=", IDT_AT + 0x20 * 8 + 4);
    a.load_eax(IDT_AT + 0x20 * 8 + 4);
    and_eax(&mut a, 0xFFFF_FF00);
    a.b(&[0xC1, 0xE8, 0x18]); // shr eax, 24: the top byte of the handler address
    cmp_eax(&mut a, 0xC0);
    a.b(&[0x0F, 0x93, 0xC0, 0x0F, 0xB6, 0xC0]); // setae
    step(&mut a, "idt");

    // ---- STEP paging ----
    // Four page tables map 16 MiB; the page directory points at them twice: at 0 and at 0xC0000000.
    a.b(&[0x31, 0xC0]);
    a.mov_r(7, PD_AT);
    a.mov_r(1, 1024);
    a.b(&[0xF3, 0xAB]); // rep stosd
    a.mov_r(7, PT_AT);
    a.mov_r(0, 3);
    a.mov_r(1, 4096);
    a.label("pt_l");
    a.b(&[0xAB, 0x05]).dw(0x1000); // stosd; add eax, 0x1000
    a.b(&[0x49]);
    a.j8(0x75, "pt_l");
    for i in 0..4u32 {
        let pde = (PT_AT + 0x1000 * i) | 3;
        a.mov_mem32(PD_AT + 4 * i, pde);
        a.mov_mem32(PD_AT + 4 * (768 + i), pde);
    }
    a.mov_r(0, PD_AT);
    a.b(&[0x0F, 0x22, 0xD8]); // mov cr3, eax
    a.b(&[0x0F, 0x20, 0xC0]); // mov eax, cr0
    or_eax(&mut a, 0x8001_0000); // PG and WP
    a.b(&[0x0F, 0x22, 0xC0]); // mov cr0, eax
    a.mov_r_label(0, "high");
    a.b(&[0x05]).dw(HIGH);
    a.b(&[0xFF, 0xE0]); // jmp eax
    a.label("high");
    a.b(&[0x81, 0xC4]).dw(HIGH); // add esp, 0xC0000000: the stack is in the alias too
    a.call("high_here");
    a.label("high_here");
    a.b(&[0x58]); // pop eax = the address of this instruction
    mov_abs_eax(&mut a, V_TMP);
    show(&mut a, "eip=", V_TMP);
    a.b(&[0x89, 0xE0]); // mov eax, esp
    mov_abs_eax(&mut a, V_CNT);
    show(&mut a, "esp=", V_CNT);
    a.b(&[0x0F, 0x20, 0xC0]); // mov eax, cr0
    mov_abs_eax(&mut a, V_TOT);
    show(&mut a, "cr0=", V_TOT);
    a.load_eax(V_TMP);
    a.b(&[0xC1, 0xE8, 0x1C]); // shr eax, 28
    cmp_eax(&mut a, 0x0C);
    sete(&mut a);
    step(&mut a, "paging_high_eip");
    // the alias reads what the identity map wrote, and the other way round
    a.mov_mem32(0x30_0000, 0xA5A5_C0DE);
    show(&mut a, "alias=", HIGH + 0x30_0000);
    a.mov_mem32(HIGH + 0x30_0004, 0x5A5A_1234);
    show(&mut a, "alias2=", 0x30_0004);
    a.load_eax(HIGH + 0x30_0000);
    cmp_eax(&mut a, 0xA5A5_C0DE);
    sete(&mut a);
    a.b(&[0x89, 0xC2]);
    a.load_eax(0x30_0004);
    cmp_eax(&mut a, 0x5A5A_1234);
    sete(&mut a);
    a.b(&[0x21, 0xD0]);
    step(&mut a, "high_alias");

    // ---- STEP ticks ----
    a.mov_mem32(V_TICKS, 0);
    out_imm(&mut a, 0x21, tick_mask);
    a.b(&[0xFB]); // sti
    a.label("tick_wait");
    a.b(&[0xF4]); // hlt
    cmp_abs_imm8(&mut a, V_TICKS, want);
    a.j8(0x72, "tick_wait");
    a.b(&[0xFA]); // cli
    out_imm(&mut a, 0x21, 0xFF);
    show(&mut a, "ticks=", V_TICKS);
    a.load_eax(V_TSC_LAST);
    a.b(&[0x2B, 0x05]).dw(V_TSC_FIRST); // sub eax, [V_TSC_FIRST]
    mov_abs_eax(&mut a, V_TMP);
    show(&mut a, "tsc_delta=", V_TMP);
    a.load_eax(V_TICKS);
    cmp_eax(&mut a, u32::from(want));
    a.b(&[0x0F, 0x93, 0xC0, 0x0F, 0xB6, 0xC0]); // setae
    step(&mut a, "pit_ticks");
    // The TSC distance between consecutive ticks, one line each.
    a.mov_mem32(V_DEV, 1);
    a.label("dl");
    a.b(&[0x8B, 0x15]).dw(V_DEV); // mov edx, [V_DEV]
    a.b(&[0x8B, 0x04, 0x95]).dw(V_TSC_ARRAY); // mov eax, [edx*4 + array]
    a.b(&[0x2B, 0x04, 0x95]).dw(V_TSC_ARRAY - 4); // sub eax, [edx*4 + array - 4]
    mov_abs_eax(&mut a, V_TMP);
    show(&mut a, "d=", V_TMP);
    inc_abs(&mut a, V_DEV);
    a.load_eax(V_DEV);
    cmp_eax(&mut a, u32::from(want));
    a.j8(0x72, "dl");
    if rate {
        out_imm(&mut a, 0x21, 0xFE);
        a.b(&[0xFB]); // sti
        rate_phase(&mut a, false, "ticks_per_s_run=");
        rate_phase(&mut a, true, "ticks_per_s_hlt=");
        a.b(&[0xFA]); // cli
        out_imm(&mut a, 0x21, 0xFF);
    }

    // ---- STEP PCI ----
    a.mov_r(0, 0x8000_0000);
    out_dx32(&mut a, 0xCF8);
    in_dx32(&mut a, 0xCF8);
    mov_abs_eax(&mut a, V_TMP);
    show(&mut a, "cf8=", V_TMP);
    a.load_eax(V_TMP);
    cmp_eax(&mut a, 0x8000_0000);
    sete(&mut a);
    step(&mut a, "pci_mech1");
    a.mov_mem32(V_DEV, 0);
    a.mov_mem32(V_PCIN, 0);
    a.label("pci_l");
    a.call("pci_one");
    inc_abs(&mut a, V_DEV);
    cmp_abs_imm8(&mut a, V_DEV, 32);
    a.j8(0x72, "pci_l");
    a.b(&[0x31, 0xC0]);
    out_dx32(&mut a, 0xCF8);
    show(&mut a, "pcicount=", V_PCIN);
    // an empty slot reads all ones: slot 31
    a.mov_r(0, 0x8000_0000 | (31 << 11));
    out_dx32(&mut a, 0xCF8);
    in_dx32(&mut a, 0xCFC);
    mov_abs_eax(&mut a, V_TMP);
    show(&mut a, "pci31=", V_TMP);
    a.load_eax(V_TMP);
    cmp_eax(&mut a, 0xFFFF_FFFF);
    sete(&mut a);
    step(&mut a, "pci_empty_slot");

    // The legacy IDE registers with no disk attached (informational): a PC with no drive reads all ones (unconfirmed).
    in_dx8(&mut a, 0x1F7);
    mov_abs_eax(&mut a, V_TMP);
    in_dx8(&mut a, 0x177);
    mov_abs_eax(&mut a, V_CNT);
    in_dx8(&mut a, 0x3F6);
    mov_abs_eax(&mut a, V_TOT);
    show(&mut a, "ide1f7=", V_TMP);
    show(&mut a, "ide177=", V_CNT);
    show(&mut a, "ide3f6=", V_TOT);

    // ---- STEP COM1 ----
    // Poll the line status register for "transmitter holding register empty" (bounded), then probe registers a driver reads.
    a.mov_r(1, 0x1_0000);
    a.label("lsr_l");
    a.b(&[0x66, 0xBA, 0xFD, 0x03, 0xEC, 0xA8, 0x20]); // mov dx,0x3FD; in al,dx; test al,0x20
    a.j8(0x75, "lsr_ok");
    a.b(&[0x49]);
    a.j8(0x75, "lsr_l");
    a.label("lsr_ok");
    in_dx8(&mut a, 0x3FD);
    mov_abs_eax(&mut a, V_TMP);
    in_dx8(&mut a, 0x3FA);
    mov_abs_eax(&mut a, V_CNT);
    out_dx8(&mut a, 0x3FB, 0x83); // LCR: DLAB on
    out_dx8(&mut a, 0x3F8, 0x0C);
    out_dx8(&mut a, 0x3F9, 0x00);
    in_dx8(&mut a, 0x3F8);
    mov_abs_eax(&mut a, V_TOT);
    in_dx8(&mut a, 0x3F9);
    mov_abs_eax(&mut a, V_T2);
    out_dx8(&mut a, 0x3FB, 0x03); // DLAB off, 8N1
    in_dx8(&mut a, 0x3FB);
    mov_abs_eax(&mut a, V_T3);
    out_dx8(&mut a, 0x3FF, 0x5A);
    in_dx8(&mut a, 0x3FF);
    mov_abs_eax(&mut a, V_P2);
    in_dx8(&mut a, 0x3FE);
    mov_abs_eax(&mut a, V_POLLS);
    show(&mut a, "lsr=", V_TMP);
    show(&mut a, "iir=", V_CNT);
    show(&mut a, "dll=", V_TOT);
    show(&mut a, "dlm=", V_T2);
    show(&mut a, "lcr=", V_T3);
    show(&mut a, "scr=", V_P2);
    show(&mut a, "msr=", V_POLLS);
    a.load_eax(V_TMP);
    and_eax(&mut a, 0x60);
    cmp_eax(&mut a, 0x60);
    sete(&mut a);
    step(&mut a, "com1_lsr");
    a.load_eax(V_TOT);
    cmp_eax(&mut a, 0x0C);
    sete(&mut a);
    a.b(&[0x89, 0xC2]);
    a.load_eax(V_T2);
    a.b(&[0x85, 0xC0]);
    sete(&mut a);
    a.b(&[0x21, 0xD0]);
    step(&mut a, "com1_divisor");
    a.load_eax(V_T3);
    cmp_eax(&mut a, 0x03);
    sete(&mut a);
    step(&mut a, "com1_lcr");
    a.load_eax(V_P2);
    cmp_eax(&mut a, 0x5A);
    sete(&mut a);
    step(&mut a, "com1_scratch");

    // ---- BIOS-area scans (informational) ----
    a.mov_r(6, 0xF_0000);
    a.mov_r(7, 0x5F50_4D5F); // "_MP_"
    a.call("scan");
    mov_abs_eax(&mut a, V_TMP);
    show(&mut a, "mpfp=", V_TMP);
    a.mov_r(6, 0xE_0000);
    a.mov_r(7, 0x2044_5352); // "RSD "
    a.call("scan");
    mov_abs_eax(&mut a, V_TMP);
    show(&mut a, "rsdp=", V_TMP);

    // ---- the end ----
    say(&mut a, "END fails=");
    a.load_eax(V_FAIL);
    hex(&mut a);
    newline(&mut a);
    a.call("power_off");

    a.label("bad_magic");
    a.b(&[0x50]);
    say(&mut a, "MB BAD ");
    a.b(&[0x58]);
    hex(&mut a);
    newline(&mut a);
    a.call("power_off");

    // The tick handler, reached through the alias.
    a.label("isr");
    a.b(&[0x50, 0x52, 0x0F, 0x31]); // push eax; push edx; rdtsc
    mov_abs_eax(&mut a, V_TSC_LAST);
    a.b(&[0x8B, 0x15]).dw(V_TICKS); // mov edx, [V_TICKS]
    a.b(&[0x89, 0x04, 0x95]).dw(V_TSC_ARRAY); // mov [edx*4 + array], eax
    cmp_abs_imm8(&mut a, V_TICKS, 0);
    a.j8(0x75, "isr_n");
    mov_abs_eax(&mut a, V_TSC_FIRST);
    a.label("isr_n");
    inc_abs(&mut a, V_TICKS);
    if m != Mutation::NoEoi {
        out_imm(&mut a, 0x20, 0x20);
    }
    a.b(&[0x5A, 0x58, 0xCF]); // pop edx; pop eax; iretd

    subroutines(&mut a);
    local_subroutines(&mut a);
    stub_table(&mut a);
    wrap(&a.finish())
}

/// Counts the PIT interrupts between two successive changes of the RTC seconds register; with `halt` the wait between reads is
/// a `hlt` (the guest is halted when the tick comes), otherwise a busy loop of port reads.
fn rate_phase(a: &mut Asm, halt: bool, key: &str) {
    let rd = [0xB0, 0x00, 0xE6, 0x70, 0xE4, 0x71, 0x0F, 0xB6, 0xC0]; // the seconds register
    let (w1, w2) = if halt {
        (uniq("h1_"), uniq("h2_"))
    } else {
        (uniq("b1_"), uniq("b2_"))
    };
    a.b(&rd);
    mov_abs_eax(a, V_T3);
    a.label(w1);
    if halt {
        a.b(&[0xF4]);
    }
    a.b(&rd);
    a.b(&[0x3B, 0x05]).dw(V_T3);
    a.j8(0x74, w1);
    mov_abs_eax(a, V_T3);
    a.mov_mem32(V_TICKS, 0);
    a.label(w2);
    if halt {
        a.b(&[0xF4]);
    }
    a.b(&rd);
    a.b(&[0x3B, 0x05]).dw(V_T3);
    a.j8(0x74, w2);
    show(a, key, V_TICKS);
}

/// `say(key)` of the information structure's dword at `off`.
fn show_in_info(a: &mut Asm, key: &str, off: u8, _unused: bool) {
    say(a, key);
    mov_edx_abs(a, V_INFO);
    mov_eax_edx_disp(a, off);
    hex(a);
    newline(a);
}
