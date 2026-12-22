use super::*;

const BASE: u64 = 0xC000_0000;

/// Registers of a 32-bit kernel whose segments have base `seg_base`, in the order of `NAMES`.
fn regs(seg_base: u64, cr0: u64, rbp: u64) -> Vec<RegisterValue> {
    let seg = RegisterValue::segment(seg_base, 0xffff_ffff, 0x08, 0xc09b);
    vec![
        RegisterValue::from_u64(0x1000),
        RegisterValue::from_u64(0x2000),
        RegisterValue::from_u64(rbp),
        RegisterValue::from_u64(0x202),
        seg,
        seg,
        RegisterValue::from_u64(cr0),
        RegisterValue::from_u64(0),
        RegisterValue::from_u64(0x5000),
        RegisterValue::from_u64(0),
    ]
}

/// 64 KiB of guest RAM: two bytes of code at 0x1000, a stack at 0x2000 and two frames (0x3000 calling up to 0x3100).
fn ram() -> Vec<u8> {
    let mut ram = vec![0u8; 0x1_0000];
    ram[0x1000..0x1002].copy_from_slice(&[0xf4, 0xc3]);
    let mut put = |at: usize, v: u32| ram[at..at + 4].copy_from_slice(&v.to_le_bytes());
    put(0x2000, 0xaaaa_0001);
    put(0x3000, 0x3100);
    put(0x3004, 0x1111_1111);
    put(0x3100, 0);
    put(0x3104, 0x2222_2222);
    ram
}

fn read(ram: &[u8]) -> impl Fn(u64, usize) -> Option<Vec<u8>> {
    move |gpa, len| {
        let at = usize::try_from(gpa).ok()?;
        ram.get(at..at.checked_add(len)?).map(<[u8]>::to_vec)
    }
}

#[test]
fn paging_off_reads_physical_addresses_and_follows_the_frames() {
    let ram = ram();
    let out = text(
        |_| Some(regs(0, 0x11, 0x3000)),
        |_| panic!("no translation while paging is off"),
        read(&ram),
    )
    .unwrap();
    assert!(out.contains("eip 0x00001000 cs 0x0008 (cpl 0)"), "{out}");
    assert!(out.contains("(if 1)"), "{out}");
    assert!(out.contains("code at eip: f4 c3 00"), "{out}");
    assert!(out.contains("stack: aaaa0001 00000000"), "{out}");
    assert!(
        out.contains("return addresses by ebp chain: 11111111 22222222\n"),
        "{out}"
    );
}

#[test]
fn paging_on_adds_the_segment_base_and_translates() {
    let ram = ram();
    let out = text(
        |_| Some(regs(BASE, 0x8000_0011, 0x3000)),
        |linear| linear.checked_sub(BASE),
        read(&ram),
    )
    .unwrap();
    assert!(out.contains("(pg 1)"), "{out}");
    assert!(out.contains("code at eip: f4 c3"), "{out}");
    assert!(out.contains("chain: 11111111 22222222\n"), "{out}");
}

#[test]
fn unmapped_memory_is_said_and_a_circular_chain_ends() {
    let mut circular = ram();
    circular[0x3000..0x3004].copy_from_slice(&0x3000u32.to_le_bytes());
    let out = text(|_| Some(regs(0, 0x11, 0x3000)), |_| None, read(&circular)).unwrap();
    assert!(out.contains("chain: 11111111\n"), "{out}");

    let out = text(
        |_| Some(regs(0, 0x8000_0011, 0x3000)),
        |_| None,
        read(&circular),
    )
    .unwrap();
    assert!(out.contains("code at eip: not readable"), "{out}");
    assert!(out.contains("stack: not readable"), "{out}");
}

#[test]
fn no_registers_means_no_text() {
    assert_eq!(text(|_| None, |_| None, |_, _| None), None);
}
