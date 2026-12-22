//! Tests of the pure string-MMIO emulation ([`run_mmio_string`]) with a fake register file, RAM and device window, and of
//! the `movs`/`stos` decoder ([`StringInsn`]). Every encoding fact the tests rely on is from memory and **unconfirmed**.

// Table and fuzz tests are long by nature, and the fake memory is filled with a truncating byte pattern on purpose.
#![allow(clippy::too_many_lines, clippy::cast_possible_truncation)]

use super::*;

const DEV: u64 = 0xfec0_0000;
const DEV_LEN: usize = 0x1_0000;
const RAM_LEN: usize = 0x2_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ev {
    Load(u64, usize),
    Store(u64, usize, u64),
}

/// RAM at 0..`RAM_LEN`, a device window at `DEV..DEV + DEV_LEN` whose bytes are its own storage, or, with `alias`, the
/// RAM bytes starting there (so a copy can overlap itself through the device).
struct Env {
    ram: Vec<u8>,
    dev: Vec<u8>,
    alias: Option<usize>,
    claimed: usize,
    log: Vec<Ev>,
}

impl Env {
    fn new() -> Self {
        let ram = (0..RAM_LEN).map(|i| (i * 7 + 3) as u8).collect();
        let dev = (0..DEV_LEN).map(|i| (i * 13 + 5) as u8).collect();
        Self {
            ram,
            dev,
            alias: None,
            claimed: DEV_LEN,
            log: Vec::new(),
        }
    }

    fn window(&mut self, gpa: u64, size: usize) -> Option<&mut [u8]> {
        let off = usize::try_from(gpa.checked_sub(DEV)?).ok()?;
        let end = off.checked_add(size)?;
        if end > self.claimed {
            return None;
        }
        match self.alias {
            Some(base) => Some(&mut self.ram[base + off..base + end]),
            None => Some(&mut self.dev[off..end]),
        }
    }
}

impl StringMmioEnv for Env {
    fn ram_read(&mut self, addr: u64, out: &mut [u8]) -> bool {
        let Ok(at) = usize::try_from(addr) else {
            return false;
        };
        match at.checked_add(out.len()) {
            Some(end) if end <= self.ram.len() => {
                out.copy_from_slice(&self.ram[at..end]);
                true
            }
            _ => false,
        }
    }

    fn ram_write(&mut self, addr: u64, data: &[u8]) -> bool {
        let Ok(at) = usize::try_from(addr) else {
            return false;
        };
        match at.checked_add(data.len()) {
            Some(end) if end <= self.ram.len() => {
                self.ram[at..end].copy_from_slice(data);
                true
            }
            _ => false,
        }
    }

    fn dev_load(&mut self, gpa: u64, size: usize) -> Option<u64> {
        let bytes = self.window(gpa, size)?;
        let mut v = [0u8; 8];
        v[..size].copy_from_slice(bytes);
        self.log.push(Ev::Load(gpa, size));
        Some(u64::from_le_bytes(v))
    }

    fn dev_store(&mut self, gpa: u64, size: usize, value: u64) -> bool {
        let Some(bytes) = self.window(gpa, size) else {
            return false;
        };
        bytes.copy_from_slice(&value.to_le_bytes()[..size]);
        self.log
            .push(Ev::Store(gpa, size, value & mask_of(size as u8)));
        true
    }
}

/// A `rep movs` from RAM to the device at `DEV + 0x100`, 32-bit addresses, `rCX` 0, bases 0.
fn req() -> StringMmioRequest {
    StringMmioRequest {
        op: StringOp::Movs,
        size: 4,
        rep: true,
        df: false,
        width: AddrWidth::Bits32,
        mode64: false,
        paging: false,
        device_is_dest: true,
        gpa: DEV + 0x100,
        rax: 0,
        rcx: 0,
        rsi: 0x2000,
        rdi: DEV + 0x100,
        src_base: 0,
        dst_base: 0,
    }
}

/// A `rep movs` from the device at `DEV + 0x100` to RAM at 0x2000.
fn req_from_device() -> StringMmioRequest {
    StringMmioRequest {
        device_is_dest: false,
        gpa: DEV + 0x100,
        rsi: DEV + 0x100,
        rdi: 0x2000,
        ..req()
    }
}

fn stos() -> StringMmioRequest {
    StringMmioRequest {
        op: StringOp::Stos,
        rsi: 0,
        src_base: 0,
        ..req()
    }
}

/// The address of element `k` of a run starting at `start`.
fn at(start: u64, k: u64, size: u64, df: bool) -> u64 {
    if df {
        start - k * size
    } else {
        start + k * size
    }
}

fn ok(r: Result<StringMmioOutcome, StringMmioRefusal>) -> StringMmioOutcome {
    r.expect("the string access is emulated")
}

const SIZES: [u8; 4] = [1, 2, 4, 8];

#[test]
fn rep_movs_from_ram_to_the_device_for_every_size_and_direction() {
    for size in SIZES {
        for df in [false, true] {
            let n = u64::from(size);
            let count = 5u64;
            let mut env = Env::new();
            let src0 = if df { 0x2000 + (count - 1) * n } else { 0x2000 };
            let dst0 = DEV + 0x100 + if df { (count - 1) * n } else { 0 };
            let r = StringMmioRequest {
                size,
                df,
                rcx: count,
                rsi: src0,
                rdi: dst0,
                gpa: dst0,
                ..req()
            };
            let before = env.ram.clone();
            let out = ok(run_mmio_string(&r, &mut env));
            assert_eq!(out.status, StringMmioStatus::Complete, "{size} {df}");
            assert_eq!(out.done, count);
            assert_eq!(out.rcx, 0);
            assert_eq!(out.rsi, at(src0, count, n, df));
            assert_eq!(out.rdi, at(dst0, count, n, df));
            assert_eq!(env.ram, before, "the source is not changed");
            for k in 0..count {
                let s = usize::try_from(at(src0, k, n, df)).unwrap();
                let mut v = [0u8; 8];
                v[..usize::from(size)].copy_from_slice(&before[s..s + usize::from(size)]);
                assert_eq!(
                    env.log[usize::try_from(k).unwrap()],
                    Ev::Store(at(dst0, k, n, df), usize::from(size), u64::from_le_bytes(v)),
                    "{size} {df} {k}"
                );
            }
            assert_eq!(env.log.len(), 5);
        }
    }
}

#[test]
fn rep_movs_from_the_device_to_ram_for_every_size_and_direction() {
    for size in SIZES {
        for df in [false, true] {
            let n = u64::from(size);
            let count = 5u64;
            let mut env = Env::new();
            let dev0 = DEV + 0x100 + if df { (count - 1) * n } else { 0 };
            let ram0 = 0x2000 + if df { (count - 1) * n } else { 0 };
            let r = StringMmioRequest {
                size,
                df,
                rcx: count,
                rsi: dev0,
                rdi: ram0,
                gpa: dev0,
                ..req_from_device()
            };
            let dev_before = env.dev.clone();
            let out = ok(run_mmio_string(&r, &mut env));
            assert_eq!(out.status, StringMmioStatus::Complete);
            assert_eq!((out.done, out.rcx), (count, 0));
            assert_eq!(out.rsi, at(dev0, count, n, df));
            assert_eq!(out.rdi, at(ram0, count, n, df));
            for k in 0..count {
                let d = usize::try_from(at(dev0, k, n, df) - DEV).unwrap();
                let m = usize::try_from(at(ram0, k, n, df)).unwrap();
                let size = usize::from(size);
                assert_eq!(
                    &env.ram[m..m + size],
                    &dev_before[d..d + size],
                    "{size} {df} {k}"
                );
            }
            assert_eq!(env.log.len(), 5);
            assert!(env.log.iter().all(|e| matches!(e, Ev::Load(_, _))));
        }
    }
}

#[test]
fn rep_stos_to_the_device_for_every_size_and_direction() {
    for size in SIZES {
        for df in [false, true] {
            let n = u64::from(size);
            let count = 6u64;
            let mut env = Env::new();
            let dst0 = DEV + 0x200 + if df { (count - 1) * n } else { 0 };
            let r = StringMmioRequest {
                size,
                df,
                rcx: count,
                rdi: dst0,
                gpa: dst0,
                rax: 0x8877_6655_4433_2211,
                ..stos()
            };
            let ram = env.ram.clone();
            let out = ok(run_mmio_string(&r, &mut env));
            assert_eq!(out.status, StringMmioStatus::Complete);
            assert_eq!((out.done, out.rcx, out.rsi), (count, 0, 0));
            assert_eq!(out.rdi, at(dst0, count, n, df));
            assert_eq!(env.ram, ram, "stos writes no RAM");
            // Only the low `size` bytes of RAX are stored.
            let value = 0x8877_6655_4433_2211u64 & mask_of(size);
            for (k, ev) in env.log.iter().enumerate() {
                assert_eq!(
                    *ev,
                    Ev::Store(at(dst0, k as u64, n, df), usize::from(size), value)
                );
            }
            assert_eq!(env.log.len(), 6);
        }
    }
}

#[test]
fn without_rep_exactly_one_element_moves_and_rcx_is_left_alone() {
    let mut env = Env::new();
    let r = StringMmioRequest {
        rep: false,
        rcx: 0x1234_5678,
        ..req()
    };
    let out = ok(run_mmio_string(&r, &mut env));
    assert_eq!((out.done, out.rcx), (1, 0x1234_5678));
    assert_eq!((out.rsi, out.rdi), (0x2004, DEV + 0x104));
    assert_eq!(out.status, StringMmioStatus::Complete);
    let mut env = Env::new();
    let out = ok(run_mmio_string(
        &StringMmioRequest {
            rep: false,
            rcx: 0,
            rax: 0xaa,
            ..stos()
        },
        &mut env,
    ));
    assert_eq!((out.done, out.rcx, out.rdi), (1, 0, DEV + 0x104));
}

#[test]
fn a_count_of_zero_touches_nothing_and_completes() {
    for r in [req(), req_from_device(), stos()] {
        let mut env = Env::new();
        let ram = env.ram.clone();
        let out = ok(run_mmio_string(&r, &mut env));
        assert_eq!(out.done, 0);
        assert_eq!(out.status, StringMmioStatus::Complete);
        assert_eq!((out.rcx, out.rsi, out.rdi), (0, r.rsi, r.rdi));
        assert!(env.log.is_empty());
        assert_eq!(env.ram, ram);
    }
    // At 16-bit width only `cx` counts: a nonzero upper half is not a count.
    let mut env = Env::new();
    let r = StringMmioRequest {
        width: AddrWidth::Bits16,
        rcx: 0xabcd_0000,
        rdi: 0x1000,
        dst_base: DEV + 0x100 - 0x1000,
        ..stos()
    };
    let out = ok(run_mmio_string(&r, &mut env));
    assert_eq!((out.done, out.rcx), (0, 0xabcd_0000));
    assert!(env.log.is_empty());
}

#[test]
fn a_count_over_the_cap_stops_at_the_cap_and_resumes() {
    let cap = MAX_MMIO_STRING_ELEMENTS;
    assert_eq!(cap, MAX_STRING_ELEMENTS);
    let mut env = Env::new();
    let first = StringMmioRequest {
        rcx: cap + 10,
        rax: 0xdead_beef,
        rdi: DEV,
        gpa: DEV,
        ..stos()
    };
    let out = ok(run_mmio_string(&first, &mut env));
    assert_eq!(out.status, StringMmioStatus::CapReached);
    assert_eq!((out.done, out.rcx, out.rdi), (cap, 10, DEV + 4 * cap));
    assert_eq!(env.log.len() as u64, cap);
    // The guest re-executes with the registers written back: the rest finishes and the totals add up.
    let again = StringMmioRequest {
        rcx: out.rcx,
        rdi: out.rdi,
        gpa: out.rdi,
        ..first
    };
    let out2 = ok(run_mmio_string(&again, &mut env));
    assert_eq!(out2.status, StringMmioStatus::Complete);
    assert_eq!(
        (out2.done, out2.rcx, out2.rdi),
        (10, 0, DEV + 4 * (cap + 10))
    );
    assert_eq!(env.log.len() as u64, cap + 10);
    // Exactly the cap is not "over".
    let mut env = Env::new();
    let exact = StringMmioRequest {
        rcx: cap,
        rdi: DEV,
        gpa: DEV,
        ..stos()
    };
    let out = ok(run_mmio_string(&exact, &mut env));
    assert_eq!((out.done, out.status), (cap, StringMmioStatus::Complete));
    // One over.
    let mut env = Env::new();
    let over = StringMmioRequest {
        rcx: cap + 1,
        ..exact
    };
    let out = ok(run_mmio_string(&over, &mut env));
    assert_eq!(
        (out.done, out.rcx, out.status),
        (cap, 1, StringMmioStatus::CapReached)
    );
}

#[test]
fn a_copy_through_a_device_that_aliases_ram_overlaps_element_by_element() {
    // The device window is ram[0x3000..]: copying 0x3000.. to the device at +4 repeats the first dword, as `rep movsd` does.
    let mut env = Env::new();
    env.alias = Some(0x3000);
    env.ram[0x3000..0x3004].copy_from_slice(&[1, 2, 3, 4]);
    let r = StringMmioRequest {
        rcx: 4,
        rsi: 0x3000,
        rdi: DEV + 4,
        gpa: DEV + 4,
        ..req()
    };
    let out = ok(run_mmio_string(&r, &mut env));
    assert_eq!(out.done, 4);
    for k in 0..5 {
        assert_eq!(
            &env.ram[0x3000 + 4 * k..0x3004 + 4 * k],
            &[1, 2, 3, 4],
            "{k}"
        );
    }
    // Backwards (DF set) from the top element, the same data moves the other way.
    let mut env = Env::new();
    env.alias = Some(0x3000);
    env.ram[0x300c..0x3010].copy_from_slice(&[9, 8, 7, 6]);
    let r = StringMmioRequest {
        df: true,
        rcx: 4,
        rsi: 0x300c,
        rdi: DEV + 8,
        gpa: DEV + 8,
        ..req()
    };
    ok(run_mmio_string(&r, &mut env));
    for k in 0..3 {
        assert_eq!(
            &env.ram[0x3008 - 4 * k..0x300c - 4 * k],
            &[9, 8, 7, 6],
            "{k}"
        );
    }
    // Device to RAM through the alias: the load reads what the previous element stored.
    let mut env = Env::new();
    env.alias = Some(0x3000);
    env.ram[0x3000..0x3004].copy_from_slice(&[5, 5, 5, 5]);
    let r = StringMmioRequest {
        rcx: 3,
        rsi: DEV,
        rdi: 0x3004,
        gpa: DEV,
        device_is_dest: false,
        ..req()
    };
    // The destination 0x3004 is the device's second dword: each element loads dword k and stores it at dword k + 1.
    ok(run_mmio_string(&r, &mut env));
    assert_eq!(&env.ram[0x3004..0x3010], &[5; 12]);
}

#[test]
fn a_device_on_both_sides_is_refused_before_the_device_is_touched() {
    // Read exit: the source is the device and the destination is too.
    let mut env = Env::new();
    let r = StringMmioRequest {
        rcx: 4,
        device_is_dest: false,
        rsi: DEV + 0x100,
        rdi: DEV + 0x200,
        gpa: DEV + 0x100,
        ..req()
    };
    assert_eq!(
        run_mmio_string(&r, &mut env),
        Err(StringMmioRefusal::OtherSideNotRam)
    );
    assert!(env.log.is_empty());
    // Write exit: the destination is the device and so is the source.
    let r = StringMmioRequest {
        rcx: 4,
        device_is_dest: true,
        rsi: DEV + 0x100,
        rdi: DEV + 0x200,
        gpa: DEV + 0x200,
        ..req()
    };
    assert_eq!(
        run_mmio_string(&r, &mut env),
        Err(StringMmioRefusal::OtherSideNotRam)
    );
    assert!(env.log.is_empty());
}

#[test]
fn the_ram_side_and_the_device_side_have_bounds() {
    // RAM side leaves guest memory after three elements: a stop with the registers of the three, RIP not advanced.
    let top = u64::try_from(RAM_LEN).unwrap();
    let mut env = Env::new();
    let r = StringMmioRequest {
        rcx: 10,
        rsi: top - 12,
        ..req()
    };
    let out = ok(run_mmio_string(&r, &mut env));
    assert_eq!(out.done, 3);
    assert_eq!(
        out.status,
        StringMmioStatus::Stopped(StringMmioRefusal::OtherSideNotRam)
    );
    assert_eq!((out.rcx, out.rsi, out.rdi), (7, top, DEV + 0x100 + 12));
    // An element that straddles the end of RAM is not served either.
    let mut env = Env::new();
    let r = StringMmioRequest {
        rcx: 1,
        rsi: top - 2,
        ..req()
    };
    assert_eq!(
        run_mmio_string(&r, &mut env),
        Err(StringMmioRefusal::OtherSideNotRam)
    );
    // Device side: the claimed window ends after two elements.
    let mut env = Env::new();
    env.claimed = 0x100 + 8;
    let r = StringMmioRequest { rcx: 5, ..req() };
    let out = ok(run_mmio_string(&r, &mut env));
    assert_eq!(out.done, 2);
    assert_eq!(
        out.status,
        StringMmioStatus::Stopped(StringMmioRefusal::NoDevice)
    );
    // The same for a load, and a device load is not lost when the RAM side is out of range.
    let mut env = Env::new();
    env.claimed = 0x100 + 8;
    let r = StringMmioRequest {
        rcx: 5,
        ..req_from_device()
    };
    let out = ok(run_mmio_string(&r, &mut env));
    assert_eq!((out.done, out.rcx), (2, 3));
    let mut env = Env::new();
    let r = StringMmioRequest {
        rcx: 5,
        rdi: top,
        ..req_from_device()
    };
    assert_eq!(
        run_mmio_string(&r, &mut env),
        Err(StringMmioRefusal::OtherSideNotRam)
    );
    assert!(env.log.is_empty(), "no device read was spent");
    // Nothing claims the first element.
    let mut env = Env::new();
    env.claimed = 0;
    assert_eq!(
        run_mmio_string(&StringMmioRequest { rcx: 1, ..req() }, &mut env),
        Err(StringMmioRefusal::NoDevice)
    );
}

#[test]
fn a_segment_base_wraps_at_4_gib_outside_64_bit_mode_only() {
    // Source in RAM: base 0xffff_f000 + rSI 0x2000 is 0x1000 in 32-bit code.
    let mut env = Env::new();
    let r = StringMmioRequest {
        rcx: 2,
        src_base: 0xffff_f000,
        rsi: 0x2000,
        ..req()
    };
    let expected: Vec<u64> = (0..2)
        .map(|k| {
            let s = 0x1000 + 4 * k;
            u64::from(u32::from_le_bytes(env.ram[s..s + 4].try_into().unwrap()))
        })
        .collect();
    let out = ok(run_mmio_string(&r, &mut env));
    assert_eq!(out.done, 2);
    assert_eq!(
        env.log,
        vec![
            Ev::Store(DEV + 0x100, 4, expected[0]),
            Ev::Store(DEV + 0x104, 4, expected[1])
        ]
    );
    // The destination's base wraps the same way: the sum is 2^32 + DEV + 0x100, which is DEV + 0x100 in 32-bit code.
    let mut env = Env::new();
    let r = StringMmioRequest {
        rcx: 1,
        dst_base: 0x1_0000_0000 + DEV - 0x1_0000,
        rdi: 0x1_0100,
        gpa: DEV + 0x100,
        ..req()
    };
    ok(run_mmio_string(&r, &mut env));
    assert_eq!(env.log.len(), 1);
    // ... and in 64-bit code the same registers do not reach the exit's address.
    let mut env = Env::new();
    let r = StringMmioRequest { mode64: true, ..r };
    assert_eq!(
        run_mmio_string(&r, &mut env),
        Err(StringMmioRefusal::AddressMismatch)
    );
    // In 64-bit code nothing wraps: the same sum is a RAM address far past guest memory.
    let mut env = Env::new();
    let r = StringMmioRequest {
        rcx: 1,
        mode64: true,
        src_base: 0xffff_f000,
        rsi: 0x2000,
        ..req()
    };
    assert_eq!(
        run_mmio_string(&r, &mut env),
        Err(StringMmioRefusal::OtherSideNotRam)
    );
}

#[test]
fn sixteen_bit_addresses_wrap_the_registers_but_refuse_the_offset() {
    // `cx`, `di` at 16 bits: the upper halves are preserved; the element at 0xfffe is the last one that fits.
    let mut env = Env::new();
    let r = StringMmioRequest {
        width: AddrWidth::Bits16,
        size: 2,
        rcx: 0x7777_0002,
        rdi: 0xabcd_fffe,
        dst_base: DEV - 0xfffe,
        gpa: DEV,
        ..stos()
    };
    let out = ok(run_mmio_string(&r, &mut env));
    assert_eq!(out.done, 1);
    assert_eq!(
        out.status,
        StringMmioStatus::Stopped(StringMmioRefusal::OffsetWrap)
    );
    assert_eq!((out.rcx, out.rdi), (0x7777_0001, 0xabcd_0000));
    // A dword at 0xfffe does not fit in the segment at all.
    let mut env = Env::new();
    let r = StringMmioRequest {
        size: 4,
        rcx: 1,
        ..r
    };
    assert_eq!(
        run_mmio_string(&r, &mut env),
        Err(StringMmioRefusal::OffsetWrap)
    );
    // DF set: stepping below zero refuses the next element and leaves the wrapped offset.
    let mut env = Env::new();
    let r = StringMmioRequest {
        width: AddrWidth::Bits16,
        size: 2,
        df: true,
        rcx: 3,
        rdi: 0x1234_0000,
        dst_base: DEV,
        gpa: DEV,
        ..stos()
    };
    let out = ok(run_mmio_string(&r, &mut env));
    assert_eq!(out.done, 1);
    assert_eq!(out.rdi, 0x1234_fffe);
    assert_eq!(out.rcx, 2);
    // A 32-bit width zero-extends what it writes into the 64-bit register.
    let mut env = Env::new();
    let r = StringMmioRequest {
        rcx: 0x1_0000_0001,
        rdi: 0xffff_0000_0000_0000 | DEV,
        gpa: DEV,
        ..stos()
    };
    let out = ok(run_mmio_string(&r, &mut env));
    assert_eq!((out.done, out.rcx, out.rdi), (1, 0, DEV + 4));
}

#[test]
fn refusals_are_named_and_touch_nothing() {
    let cases: Vec<(StringMmioRequest, StringMmioRefusal, &str)> = vec![
        (
            StringMmioRequest {
                paging: true,
                rcx: 1,
                ..req()
            },
            StringMmioRefusal::PagingOn,
            "string mmio: paging on",
        ),
        (
            StringMmioRequest {
                size: 3,
                rcx: 1,
                ..req()
            },
            StringMmioRefusal::BadSize,
            "string mmio: bad element size",
        ),
        (
            StringMmioRequest {
                size: 0,
                rcx: 1,
                ..req()
            },
            StringMmioRefusal::BadSize,
            "string mmio: bad element size",
        ),
        (
            StringMmioRequest {
                device_is_dest: false,
                rcx: 1,
                ..stos()
            },
            StringMmioRefusal::DirectionMismatch,
            "string mmio: direction mismatch",
        ),
        (
            StringMmioRequest {
                gpa: DEV + 0x101,
                rcx: 1,
                ..req()
            },
            StringMmioRefusal::AddressMismatch,
            "string mmio: address mismatch",
        ),
        (
            StringMmioRequest {
                gpa: DEV + 0x100,
                rcx: 1,
                rsi: DEV + 0x104,
                ..req_from_device()
            },
            StringMmioRefusal::AddressMismatch,
            "string mmio: address mismatch",
        ),
        (
            StringMmioRequest {
                width: AddrWidth::Bits16,
                size: 4,
                rcx: 1,
                rdi: 0xfffe,
                dst_base: DEV - 0xfffe,
                gpa: DEV,
                ..req()
            },
            StringMmioRefusal::OffsetWrap,
            "string mmio: offset wraps address width",
        ),
        (
            StringMmioRequest {
                rcx: 1,
                rsi: 0x4_0000,
                ..req()
            },
            StringMmioRefusal::OtherSideNotRam,
            "string mmio: other side not guest ram",
        ),
    ];
    for (r, why, reason) in cases {
        let mut env = Env::new();
        let (ram, dev) = (env.ram.clone(), env.dev.clone());
        assert_eq!(run_mmio_string(&r, &mut env), Err(why), "{r:?}");
        assert_eq!(why.reason(), reason);
        assert!(
            env.log.is_empty() && env.ram == ram && env.dev == dev,
            "{r:?}"
        );
    }
    // The remaining reasons have names too, all distinct and all in the `string mmio:` family.
    let all = [
        StringMmioRefusal::PagingOn,
        StringMmioRefusal::BadSize,
        StringMmioRefusal::DirectionMismatch,
        StringMmioRefusal::AddressMismatch,
        StringMmioRefusal::OtherSideNotRam,
        StringMmioRefusal::NoDevice,
        StringMmioRefusal::OffsetWrap,
        StringMmioRefusal::RegistersUnavailable,
        StringMmioRefusal::RipOverflow,
    ];
    let mut names: Vec<&str> = all.iter().map(|w| w.reason()).collect();
    assert!(names.iter().all(|n| n.starts_with("string mmio: ")));
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), all.len());
}

#[test]
fn the_next_instruction_pointer_wraps_at_the_code_size() {
    assert_eq!(next_rip(CodeMode::Bits16, 0xffff, 2), Ok(1));
    assert_eq!(next_rip(CodeMode::Bits32, 0xffff_ffff, 2), Ok(1));
    assert_eq!(next_rip(CodeMode::Bits32, 0x1000, 2), Ok(0x1002));
    assert_eq!(
        next_rip(CodeMode::Bits64, u64::MAX, 1),
        Err(StringMmioRefusal::RipOverflow)
    );
    assert_eq!(next_rip(CodeMode::Bits64, u64::MAX - 2, 2), Ok(u64::MAX));
}

// ---- the decoder ---------------------------------------------------------------------------------------------------

fn insn(bytes: &[u8], mode: CodeMode) -> Result<StringInsn, Refusal> {
    StringInsn::decode(bytes, mode)
}

#[test]
fn movs_and_stos_decode_with_their_prefixes() {
    use CodeMode::{Bits16, Bits32, Bits64};
    // (bytes, mode, op, element size, rep, address size, segment, length)
    #[allow(clippy::type_complexity)]
    let table: Vec<(&[u8], CodeMode, StringOp, u8, bool, u8, Option<Segment>, u8)> = vec![
        (&[0xa4], Bits32, StringOp::Movs, 1, false, 4, None, 1),
        (&[0xa5], Bits32, StringOp::Movs, 4, false, 4, None, 1),
        (&[0xa5], Bits16, StringOp::Movs, 2, false, 2, None, 1),
        (&[0xa5], Bits64, StringOp::Movs, 4, false, 8, None, 1),
        (&[0x66, 0xa5], Bits32, StringOp::Movs, 2, false, 4, None, 2),
        (&[0x66, 0xa5], Bits16, StringOp::Movs, 4, false, 2, None, 2),
        (&[0x48, 0xa5], Bits64, StringOp::Movs, 8, false, 8, None, 2),
        (
            &[0x66, 0x48, 0xa5],
            Bits64,
            StringOp::Movs,
            8,
            false,
            8,
            None,
            3,
        ),
        (&[0xf3, 0xa4], Bits32, StringOp::Movs, 1, true, 4, None, 2),
        (&[0xf2, 0xa5], Bits32, StringOp::Movs, 4, true, 4, None, 2),
        (
            &[0xf3, 0x67, 0xa5],
            Bits32,
            StringOp::Movs,
            4,
            true,
            2,
            None,
            3,
        ),
        (
            &[0x67, 0xf3, 0xa5],
            Bits16,
            StringOp::Movs,
            2,
            true,
            4,
            None,
            3,
        ),
        (
            &[0xf3, 0x67, 0xa5],
            Bits64,
            StringOp::Movs,
            4,
            true,
            4,
            None,
            3,
        ),
        (
            &[0x2e, 0xf3, 0xa5],
            Bits32,
            StringOp::Movs,
            4,
            true,
            4,
            Some(Segment::Cs),
            3,
        ),
        (
            &[0x65, 0xa4],
            Bits32,
            StringOp::Movs,
            1,
            false,
            4,
            Some(Segment::Gs),
            2,
        ),
        (&[0xaa], Bits32, StringOp::Stos, 1, false, 4, None, 1),
        (&[0xab], Bits32, StringOp::Stos, 4, false, 4, None, 1),
        (&[0xf3, 0xab], Bits16, StringOp::Stos, 2, true, 2, None, 2),
        (
            &[0xf3, 0x66, 0xab],
            Bits16,
            StringOp::Stos,
            4,
            true,
            2,
            None,
            3,
        ),
        (
            &[0xf3, 0x48, 0xab],
            Bits64,
            StringOp::Stos,
            8,
            true,
            8,
            None,
            3,
        ),
        // In 32-bit code 0x48 is `dec eax`, not REX.W: it is an unsupported opcode, not a prefix.
    ];
    for (bytes, mode, op, size, rep, addr, segment, len) in table {
        let got = insn(bytes, mode).unwrap_or_else(|e| panic!("{bytes:02x?} {mode:?}: {e:?}"));
        assert_eq!(
            got,
            StringInsn {
                op,
                elem_size: size,
                rep,
                addr_size: addr,
                segment,
                len
            },
            "{bytes:02x?} {mode:?}"
        );
        // Trailing bytes are not part of the instruction.
        let mut longer = bytes.to_vec();
        longer.extend_from_slice(&[0x90, 0x90]);
        assert_eq!(insn(&longer, mode), Ok(got));
        // Every proper prefix is truncated.
        for cut in 0..bytes.len() {
            assert_eq!(
                insn(&bytes[..cut], mode),
                Err(Refusal::Truncated),
                "{bytes:02x?} cut {cut}"
            );
        }
    }
}

#[test]
fn other_string_instructions_and_odd_bytes_keep_their_refusals() {
    use CodeMode::{Bits32, Bits64};
    for op in [0xa6u8, 0xa7, 0xac, 0xad, 0xae, 0xaf, 0x6c, 0x6d, 0x6e, 0x6f] {
        assert_eq!(insn(&[op], Bits32), Err(Refusal::StringOperation(op)));
        assert_eq!(insn(&[0xf3, op], Bits32), Err(Refusal::StringOperation(op)));
    }
    assert_eq!(insn(&[0x8b, 0x00], Bits32), Err(Refusal::Opcode(0x8b)));
    assert_eq!(insn(&[0x48, 0xa5], Bits32), Err(Refusal::Opcode(0x48)));
    assert_eq!(insn(&[0xf0, 0xa5], Bits32), Err(Refusal::Lock));
    assert_eq!(
        insn(&[0x48, 0x66, 0xa5], Bits64),
        Err(Refusal::RexNotAdjacent)
    );
    assert_eq!(insn(&[], Bits32), Err(Refusal::Truncated));
    // Sixteen prefixes push the opcode past the 15-byte limit.
    let mut long = vec![0x66u8; 15];
    long.push(0xa5);
    assert_eq!(insn(&long, Bits32), Err(Refusal::TooLong));
    let mut fourteen = vec![0x66u8; 14];
    fourteen.push(0xa5);
    assert_eq!(insn(&fourteen, Bits32).map(|i| i.len), Ok(15));
}

// ---- fuzz ------------------------------------------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    /// A value that is often near an edge of RAM, the device window, a width or zero.
    fn interesting(&mut self) -> u64 {
        let edges = [
            0u64,
            1,
            0x2000,
            u64::try_from(RAM_LEN).unwrap(),
            u64::try_from(RAM_LEN).unwrap() - 4,
            DEV,
            DEV + 0x100,
            DEV + u64::try_from(DEV_LEN).unwrap(),
            DEV + u64::try_from(DEV_LEN).unwrap() - 4,
            0xffff,
            0xfffe,
            0x1_0000,
            0xffff_ffff,
            0xffff_fffc,
            u64::MAX,
            MAX_MMIO_STRING_ELEMENTS,
            MAX_MMIO_STRING_ELEMENTS + 1,
        ];
        let base = edges[usize::try_from(self.below(edges.len() as u64)).unwrap()];
        match self.below(4) {
            0 => base,
            1 => base.wrapping_add(self.below(16)),
            2 => base.wrapping_sub(self.below(16)),
            _ => self.next(),
        }
    }
}

#[test]
fn seeded_fuzz_of_20000_register_and_memory_states_keeps_its_invariants() {
    let template = Env::new();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let (mut served, mut refused, mut stopped, mut capped) = (0u32, 0u32, 0u32, 0u32);
    for round in 0..20_000u32 {
        let size = if rng.below(40) == 0 {
            u8::try_from(rng.below(10)).unwrap()
        } else {
            SIZES[usize::try_from(rng.below(4)).unwrap()]
        };
        let width = match rng.below(3) {
            0 => AddrWidth::Bits16,
            1 => AddrWidth::Bits32,
            _ => AddrWidth::Bits64,
        };
        let device_is_dest = rng.below(2) == 0;
        let op = if rng.below(2) == 0 {
            StringOp::Movs
        } else {
            StringOp::Stos
        };
        // Two thirds of the rounds are shaped like a real access (32-bit, bases 0, one side in the device window, the
        // other in RAM, a small or capped count); the rest are anything.
        let shaped = rng.below(3) != 0;
        let (mut rsi, mut rdi, mut rcx) = (rng.interesting(), rng.interesting(), rng.interesting());
        let (mut src_base, mut dst_base) = (
            if rng.below(3) == 0 {
                rng.interesting()
            } else {
                0
            },
            if rng.below(3) == 0 {
                rng.interesting()
            } else {
                0
            },
        );
        let mut width = width;
        if shaped {
            width = AddrWidth::Bits32;
            let ram = rng.below(u64::try_from(RAM_LEN).unwrap());
            let dev = DEV + rng.below(0x3000);
            (rsi, rdi) = if device_is_dest {
                (ram, dev)
            } else {
                (dev, ram)
            };
            if op == StringOp::Stos {
                rsi = rng.next();
            }
            (src_base, dst_base) = (0, 0);
            rcx = match rng.below(5) {
                0 => rng.below(6),
                1 => rng.below(300),
                2 => MAX_MMIO_STRING_ELEMENTS - 1 + rng.below(4),
                3 => rng.below(0x3000),
                _ => rng.next(),
            };
        }
        let mut r = StringMmioRequest {
            op,
            size,
            rep: rng.below(4) != 0,
            df: rng.below(2) == 0,
            width,
            mode64: !shaped && rng.below(3) == 0,
            paging: rng.below(30) == 0,
            device_is_dest,
            gpa: 0,
            rax: rng.next(),
            rcx,
            rsi,
            rdi,
            src_base,
            dst_base,
        };
        // Usually give the exit's address its true value so that the elements run; sometimes a wrong one.
        let (index, base) = if device_is_dest {
            (rdi, dst_base)
        } else {
            (rsi, src_base)
        };
        let lin = base.wrapping_add(index & width_mask(width));
        r.gpa = if rng.below(10) == 0 {
            rng.next()
        } else if r.mode64 {
            lin
        } else {
            lin & 0xffff_ffff
        };
        let mut env = Env {
            ram: template.ram.clone(),
            dev: template.dev.clone(),
            alias: None,
            claimed: DEV_LEN,
            log: Vec::new(),
        };
        env.alias = if rng.below(5) == 0 {
            Some(usize::try_from(rng.below(0x8000)).unwrap())
        } else {
            None
        };
        env.claimed = if rng.below(5) == 0 {
            usize::try_from(rng.below(0x2000)).unwrap()
        } else {
            DEV_LEN
        };
        let before = (&template.ram, &template.dev);
        let result = run_mmio_string(&r, &mut env);
        let Ok(out) = result else {
            refused += 1;
            assert!(
                env.log.is_empty(),
                "round {round}: a refusal touched the device: {r:?}"
            );
            assert!(
                &env.ram == before.0 && &env.dev == before.1,
                "round {round}: a refusal wrote memory"
            );
            continue;
        };
        served += 1;
        let mask = width_mask(width);
        let wanted = if r.rep { r.rcx & mask } else { 1 };
        assert!(
            out.done <= MAX_MMIO_STRING_ELEMENTS && out.done <= wanted,
            "round {round}"
        );
        match out.status {
            StringMmioStatus::Complete => assert_eq!(out.done, wanted, "round {round}"),
            StringMmioStatus::CapReached => {
                capped += 1;
                assert!(
                    out.done == MAX_MMIO_STRING_ELEMENTS && wanted > out.done,
                    "round {round}"
                );
            }
            StringMmioStatus::Stopped(_) => {
                stopped += 1;
                assert!(out.done > 0 && out.done < wanted, "round {round}");
            }
        }
        let ops = env.log.len() as u64;
        match out.status {
            StringMmioStatus::Stopped(_) => assert!(ops <= out.done + 1, "round {round}"),
            _ => assert_eq!(ops, out.done, "round {round}"),
        }
        // The registers follow the arithmetic of the elements done, modulo the width.
        let modulus = i128::from(mask) + 1;
        let moved = i128::from(out.done) * i128::from(size) * if r.df { -1 } else { 1 };
        let expect =
            |reg: u64| u64::try_from((i128::from(reg & mask) + moved).rem_euclid(modulus)).unwrap();
        assert_eq!(
            out.rdi,
            merge(width, r.rdi, expect(r.rdi)),
            "round {round}: {r:?}"
        );
        if op == StringOp::Movs {
            assert_eq!(out.rsi, merge(width, r.rsi, expect(r.rsi)), "round {round}");
        } else {
            assert_eq!(out.rsi, r.rsi, "round {round}");
        }
        if r.rep {
            assert_eq!(
                out.rcx,
                merge(width, r.rcx, wanted - out.done),
                "round {round}"
            );
        } else {
            assert_eq!(out.rcx, r.rcx, "round {round}");
        }
        // `stos` writes no RAM; the device side of a `movs` never changes RAM when the device is the destination
        // (unless it aliases RAM, which the other tests cover).
        if op == StringOp::Stos && env.alias.is_none() {
            assert_eq!(&env.ram, before.0, "round {round}");
        }
    }
    // The fuzz must reach each outcome, or it proves little.
    assert!(
        served > 3_000 && refused > 1_000,
        "served {served}, refused {refused}"
    );
    assert!(
        stopped > 20 && capped > 20,
        "stopped {stopped}, capped {capped}"
    );
}

// ---- BEGIN round 5 survivors ----
// docs/mutation-audit-round5-2026-12-20.md rows 5 and 6 (lines of 0ce67e9).

/// A device that records the raw values it is handed, without masking them itself.
struct RawDevice {
    stores: Vec<(u64, usize, u64)>,
}

impl StringMmioEnv for RawDevice {
    fn ram_read(&mut self, _addr: u64, _out: &mut [u8]) -> bool {
        false
    }
    fn ram_write(&mut self, _addr: u64, _data: &[u8]) -> bool {
        false
    }
    fn dev_load(&mut self, _gpa: u64, _size: usize) -> Option<u64> {
        None
    }
    fn dev_store(&mut self, gpa: u64, size: usize, value: u64) -> bool {
        self.stores.push((gpa, size, value));
        true
    }
}

// mmio_string.rs:322 `size * 8` -> `size * 9` in `mask_of`: the device is handed exactly the low `size` bytes.
#[test]
fn a_stos_hands_the_device_the_value_masked_to_the_element_size() {
    for (size, want) in [(1u8, 0xffu64), (2, 0xffff), (4, 0xffff_ffff), (8, u64::MAX)] {
        let r = StringMmioRequest {
            size,
            rcx: 1,
            rax: u64::MAX,
            ..stos()
        };
        let mut dev = RawDevice { stores: Vec::new() };
        let out = run_mmio_string(&r, &mut dev).unwrap();
        assert_eq!(out.status, StringMmioStatus::Complete);
        assert_eq!(
            dev.stores,
            vec![(DEV + 0x100, usize::from(size), want)],
            "size {size}"
        );
    }
    assert_eq!(mask_of(1), 0xff);
    assert_eq!(mask_of(2), 0xffff);
    assert_eq!(mask_of(4), 0xffff_ffff);
    assert_eq!(mask_of(8), u64::MAX);
}

// mmio_string.rs:220 `*n <= mask` -> `< mask` in `Index::step`: stepping onto the last byte of the segment is not a wrap.
#[test]
fn a_step_onto_the_last_byte_of_the_16_bit_segment_is_not_a_wrap() {
    // Linear address = base + offset: the device byte at DEV + 0x100 is offset 0xFFFE.
    let base = (DEV + 0x100).wrapping_sub(0xfffe);
    let at_the_top = StringMmioRequest {
        size: 1,
        width: AddrWidth::Bits16,
        rcx: 2,
        rdi: 0xfffe,
        dst_base: base,
        gpa: DEV + 0x100,
        rax: 0x5a,
        ..stos()
    };
    let mut dev = RawDevice { stores: Vec::new() };
    let out = run_mmio_string(&at_the_top, &mut dev).unwrap();
    assert_eq!(
        dev.stores,
        vec![(DEV + 0x100, 1, 0x5a), (DEV + 0x101, 1, 0x5a)]
    );
    assert_eq!(out.status, StringMmioStatus::Complete);
    assert_eq!((out.done, out.rcx, out.rdi), (2, 0, 0));
    // A third element is past the top: the call stops after two, and the next exit would be refused as a wrap.
    let three = StringMmioRequest {
        rcx: 3,
        ..at_the_top
    };
    let mut dev = RawDevice { stores: Vec::new() };
    let out = run_mmio_string(&three, &mut dev).unwrap();
    assert_eq!(dev.stores.len(), 2);
    assert_eq!(out.done, 2);
    assert_eq!(
        out.status,
        StringMmioStatus::Stopped(StringMmioRefusal::OffsetWrap)
    );
    assert_eq!((out.rcx, out.rdi), (1, 0));
}
// ---- END round 5 survivors ----
