use super::*;
use hypervkit_boot::loader::{Placement, flat_gdt};
use hypervkit_boot::multiboot_layout::{DEFAULT_GDT_BASE, GDT_BYTES};
use hypervkit_whv::GDT_LIMIT;

const MIB: u64 = 1 << 20;

fn placement() -> Placement {
    Placement {
        entry: EntryState::new(0x10_0000, 0x40_0000, 0xFF_FFF0),
        kernel_low: MIB + 0x1000,
        kernel_high: MIB + 0x2000,
        modules: vec![(0x10_3000, 0x10_4000)],
        bootinfo_addr: 0x10_5000,
        bootinfo_end: 0x10_5800,
    }
}

#[test]
fn sizes_agree() {
    assert_eq!(GDT_BYTES as usize, flat_gdt().len());
    assert_eq!(GDT_BYTES, u32::from(GDT_LIMIT) + 1);
}

#[test]
fn the_default_base_is_clear_of_a_loaded_placement_and_the_table_is_decoded_through_the_registers()
{
    let p = placement();
    let e = entry32(&p.entry, DEFAULT_GDT_BASE).unwrap();
    assert_eq!(
        (e.eip, e.esp, e.eax, e.ebx, e.gdt_base),
        (0x10_0000, 0xFF_FFF0, 0x2BAD_B002, 0x40_0000, 0x7000)
    );
    let regs = e.registers();
    let gdtr = regs
        .iter()
        .find(|r| r.0 == hypervkit_whv::reg::GDTR)
        .unwrap();
    assert_eq!(
        gdtr.1.0,
        hypervkit_whv::RegisterValue::table(0x7000, GDT_LIMIT).0
    );
    let cr0 = regs
        .iter()
        .find(|r| r.0 == hypervkit_whv::reg::CR0)
        .unwrap();
    assert_eq!(cr0.1.as_u64(), u64::from(p.entry.cr0));
}

#[test]
fn a_state_that_registers_could_not_honour_is_refused() {
    let base = EntryState::new(0x10_0000, 0x40_0000, 0xFF_FFF0);
    let mut s = base;
    s.cs.selector = 0x08;
    assert_eq!(entry32(&s, 0x7000), Err(EntryError::StateMismatch("cs")));
    let mut s = base;
    s.data.attributes = 0x0093;
    assert_eq!(entry32(&s, 0x7000), Err(EntryError::StateMismatch("data")));
    let mut s = base;
    s.data.limit = 0xFFFF;
    assert_eq!(entry32(&s, 0x7000), Err(EntryError::StateMismatch("data")));
    let mut s = base;
    s.cr0 = 0x11;
    assert_eq!(entry32(&s, 0x7000), Err(EntryError::StateMismatch("cr0")));
    let mut s = base;
    s.eflags = 0x202;
    assert_eq!(
        entry32(&s, 0x7000),
        Err(EntryError::StateMismatch("eflags"))
    );
}
