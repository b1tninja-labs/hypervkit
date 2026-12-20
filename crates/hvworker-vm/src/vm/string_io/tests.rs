use super::*;

/// Guest memory of `size` bytes at address `base`; anything else faults.
struct Mem {
    base: u64,
    bytes: Vec<u8>,
}

impl Mem {
    fn new(base: u64, size: usize) -> Self {
        Self {
            base,
            bytes: vec![0; size],
        }
    }
    fn range(&self, addr: u64, len: usize) -> Option<std::ops::Range<usize>> {
        let off = usize::try_from(addr.checked_sub(self.base)?).ok()?;
        let end = off.checked_add(len)?;
        (end <= self.bytes.len()).then_some(off..end)
    }
}

impl StringMemory for Mem {
    fn read(&mut self, addr: u64, out: &mut [u8]) -> Result<(), MemFault> {
        let r = self.range(addr, out.len()).ok_or(MemFault)?;
        out.copy_from_slice(&self.bytes[r]);
        Ok(())
    }
    fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), MemFault> {
        let r = self.range(addr, data.len()).ok_or(MemFault)?;
        self.bytes[r].copy_from_slice(data);
        Ok(())
    }
}

/// A port that returns an incrementing counter and records every write.
#[derive(Default)]
struct Dev {
    next: u32,
    ins: u32,
    outs: Vec<(u16, u8, u32)>,
}

impl StringPort for Dev {
    fn port_in(&mut self, _port: u16, _size: u8) -> u32 {
        self.ins += 1;
        self.next += 1;
        self.next
    }
    fn port_out(&mut self, port: u16, size: u8, value: u32) {
        self.outs.push((port, size, value));
    }
}

fn req(write: bool, size: u8, rep: bool, df: bool, count: u64, index: u64) -> StringIoRequest {
    StringIoRequest {
        port: 0x1f0,
        write,
        size,
        rep,
        df,
        addr_width: AddrWidth::Bits32,
        rcx: count,
        rsi: if write { index } else { 0x1111 },
        rdi: if write { 0x2222 } else { index },
        seg_base: 0,
    }
}

#[test]
fn rep_insw_fills_memory_and_zeroes_rcx() {
    let mut mem = Mem::new(0x1000, 0x100);
    let mut dev = Dev::default();
    let r = run_string_io(&req(false, 2, true, false, 4, 0x1010), &mut mem, &mut dev);
    assert_eq!(r.status, StringIoStatus::Complete);
    assert_eq!((r.done, r.rcx, r.rdi, r.rsi), (4, 0, 0x1018, 0x1111));
    assert_eq!(&mem.bytes[0x10..0x18], &[1, 0, 2, 0, 3, 0, 4, 0]);
}

#[test]
fn insb_and_insd_widths() {
    let mut mem = Mem::new(0, 0x40);
    let mut dev = Dev::default();
    let r = run_string_io(&req(false, 1, false, false, 99, 0x10), &mut mem, &mut dev);
    assert_eq!((r.done, r.rcx, r.rdi), (1, 99, 0x11));
    assert_eq!(mem.bytes[0x10], 1);
    assert_eq!(mem.bytes[0x11], 0);
    let r = run_string_io(&req(false, 4, true, false, 2, 0x20), &mut mem, &mut dev);
    assert_eq!((r.done, r.rdi), (2, 0x28));
    assert_eq!(&mem.bytes[0x20..0x28], &[2, 0, 0, 0, 3, 0, 0, 0]);
}

#[test]
fn outs_reads_memory_and_writes_the_port() {
    let mut mem = Mem::new(0, 0x40);
    mem.bytes[0x10..0x18].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let mut dev = Dev::default();
    let r = run_string_io(&req(true, 2, true, false, 3, 0x10), &mut mem, &mut dev);
    assert_eq!(r.status, StringIoStatus::Complete);
    assert_eq!((r.done, r.rcx, r.rsi, r.rdi), (3, 0, 0x16, 0x2222));
    assert_eq!(
        dev.outs,
        vec![(0x1f0, 2, 0x0201), (0x1f0, 2, 0x0403), (0x1f0, 2, 0x0605)]
    );
    let r = run_string_io(&req(true, 1, false, false, 0, 0x17), &mut mem, &mut dev);
    assert_eq!((r.done, r.rsi), (1, 0x18));
    assert_eq!(dev.outs.last(), Some(&(0x1f0, 1, 8)));
    let r = run_string_io(&req(true, 4, false, false, 0, 0x10), &mut mem, &mut dev);
    assert_eq!(dev.outs.last(), Some(&(0x1f0, 4, 0x0403_0201)));
    assert_eq!(r.rsi, 0x14);
}

#[test]
fn direction_flag_steps_down() {
    let mut mem = Mem::new(0, 0x40);
    let mut dev = Dev::default();
    let r = run_string_io(&req(false, 2, true, true, 3, 0x12), &mut mem, &mut dev);
    assert_eq!((r.done, r.rdi), (3, 0x0c));
    assert_eq!(&mem.bytes[0x0c..0x14], &[0, 0, 3, 0, 2, 0, 1, 0]);
    mem.bytes[0x20..0x24].copy_from_slice(&[9, 9, 7, 7]);
    let r = run_string_io(&req(true, 2, true, true, 2, 0x22), &mut mem, &mut dev);
    assert_eq!((r.rsi, r.rcx), (0x1e, 0));
    assert_eq!(&dev.outs, &[(0x1f0, 2, 0x0707), (0x1f0, 2, 0x0909)]);
}

#[test]
fn rep_with_zero_count_does_nothing() {
    let mut mem = Mem::new(0, 0x10);
    let mut dev = Dev::default();
    let q = req(false, 2, true, false, 0, 0x4);
    let r = run_string_io(&q, &mut mem, &mut dev);
    assert_eq!(r.status, StringIoStatus::Complete);
    assert_eq!((r.done, r.rcx, r.rdi), (0, 0, 0x4));
    assert_eq!(dev.ins, 0);
    // The upper half of RCX does not count in 32-bit mode: ecx is 0.
    let r = run_string_io(
        &req(false, 2, true, false, 1 << 40, 0x4),
        &mut mem,
        &mut dev,
    );
    assert_eq!((r.done, r.status), (0, StringIoStatus::Complete));
    assert_eq!(dev.ins, 0);
}

#[test]
fn a_count_over_the_cap_is_cut_and_resumable() {
    let n = MAX_STRING_ELEMENTS + 10;
    let mut mem = Mem::new(0, usize::try_from(n).unwrap() * 2);
    let mut dev = Dev::default();
    let r = run_string_io(&req(false, 2, true, false, n, 0), &mut mem, &mut dev);
    assert_eq!(r.status, StringIoStatus::CapReached);
    assert_eq!(
        (r.done, r.rcx, r.rdi),
        (MAX_STRING_ELEMENTS, 10, MAX_STRING_ELEMENTS * 2)
    );
    assert_eq!(dev.ins, u32::try_from(MAX_STRING_ELEMENTS).unwrap());
    // The second exit finishes it.
    let mut q = req(false, 2, true, false, r.rcx, r.rdi);
    q.rsi = r.rsi;
    let r2 = run_string_io(&q, &mut mem, &mut dev);
    assert_eq!(
        (r2.status, r2.done, r2.rcx, r2.rdi),
        (StringIoStatus::Complete, 10, 0, n * 2)
    );
}

#[test]
fn a_huge_count_is_bounded() {
    let mut mem = Mem::new(0, 1 << 16);
    let mut dev = Dev::default();
    let mut q = req(false, 1, true, false, u64::MAX, 0);
    q.addr_width = AddrWidth::Bits64;
    let r = run_string_io(&q, &mut mem, &mut dev);
    assert_eq!(r.status, StringIoStatus::CapReached);
    assert_eq!(r.done, MAX_STRING_ELEMENTS);
    assert_eq!(r.rcx, u64::MAX - MAX_STRING_ELEMENTS);
}

#[test]
fn a_fault_midway_keeps_the_completed_elements() {
    let mut mem = Mem::new(0x1000, 6);
    let mut dev = Dev::default();
    let r = run_string_io(&req(false, 2, true, false, 5, 0x1000), &mut mem, &mut dev);
    assert_eq!(
        r.status,
        StringIoStatus::MemoryFault {
            addr: 0x1006,
            device_read_lost: true
        }
    );
    assert_eq!((r.done, r.rcx, r.rdi), (3, 2, 0x1006));
    // Four elements were read from the device; the fourth was lost.
    assert_eq!(dev.ins, 4);
    assert_eq!(&mem.bytes, &[1, 0, 2, 0, 3, 0]);

    let mut dev = Dev::default();
    let r = run_string_io(&req(true, 2, true, false, 5, 0x1000), &mut mem, &mut dev);
    assert_eq!(
        r.status,
        StringIoStatus::MemoryFault {
            addr: 0x1006,
            device_read_lost: false
        }
    );
    assert_eq!((r.done, r.rcx, r.rsi), (3, 2, 0x1006));
    assert_eq!(dev.outs.len(), 3);
}

#[test]
fn a_straddling_element_faults_without_a_partial_write() {
    let mut mem = Mem::new(0, 5);
    let mut dev = Dev::default();
    let r = run_string_io(&req(false, 4, true, false, 1, 3), &mut mem, &mut dev);
    assert!(matches!(
        r.status,
        StringIoStatus::MemoryFault { addr: 3, .. }
    ));
    assert_eq!(mem.bytes, vec![0; 5]);
}

#[test]
fn offset_wrap_at_4_gib_is_refused_at_the_element() {
    let mut mem = Mem::new(0, 16);
    let mut dev = Dev::default();
    // Two bytes remain below 4 GiB; the guest asked for four. The memory is never reached for the wrapping ones.
    let r = run_string_io(
        &req(true, 1, true, false, 4, 0xffff_fffe),
        &mut Wide,
        &mut dev,
    );
    assert_eq!(r.status, StringIoStatus::OffsetWrap);
    assert_eq!((r.done, r.rcx, r.rsi), (2, 2, 0));
    // An element that would straddle the top is refused, not split.
    let r = run_string_io(
        &req(false, 4, true, false, 1, 0xffff_fffe),
        &mut mem,
        &mut dev,
    );
    assert_eq!(
        (r.status, r.done, r.rdi),
        (StringIoStatus::OffsetWrap, 0, 0xffff_fffe)
    );
}

/// Memory that accepts everything and keeps nothing, for wrap tests at huge addresses.
struct Wide;
impl StringMemory for Wide {
    fn read(&mut self, _a: u64, out: &mut [u8]) -> Result<(), MemFault> {
        out.fill(0xaa);
        Ok(())
    }
    fn write(&mut self, _a: u64, _d: &[u8]) -> Result<(), MemFault> {
        Ok(())
    }
}

#[test]
fn offset_wrap_below_zero_with_df_is_refused() {
    let mut dev = Dev::default();
    let r = run_string_io(&req(true, 1, true, true, 3, 1), &mut Wide, &mut dev);
    assert_eq!(r.status, StringIoStatus::OffsetWrap);
    assert_eq!((r.done, r.rcx, r.rsi), (2, 1, 0xffff_ffff));
    assert_eq!(dev.outs.len(), 2);
}

#[test]
fn sixteen_bit_registers_leave_the_upper_bits_alone() {
    let mut dev = Dev::default();
    let mut q = req(true, 1, true, false, 0xABCD_0003, 0x1234_FFFE);
    q.addr_width = AddrWidth::Bits16;
    q.rsi = 0x1234_FFFE;
    let r = run_string_io(&q, &mut Wide, &mut dev);
    // cx = 3 but only two bytes remain in the 64 KiB segment.
    assert_eq!(r.status, StringIoStatus::OffsetWrap);
    assert_eq!((r.done, r.rcx, r.rsi), (2, 0xABCD_0001, 0x1234_0000));
}

#[test]
fn the_segment_base_is_added_and_a_base_overflow_is_refused() {
    let mut mem = Mem::new(0x5000, 0x10);
    let mut dev = Dev::default();
    let mut q = req(false, 1, true, false, 2, 4);
    q.seg_base = 0x5000;
    let r = run_string_io(&q, &mut mem, &mut dev);
    assert_eq!((r.done, r.rdi), (2, 6));
    assert_eq!(&mem.bytes[4..6], &[1, 2]);
    let mut q = req(false, 1, false, false, 0, 0x10);
    q.addr_width = AddrWidth::Bits64;
    q.seg_base = u64::MAX - 5;
    let r = run_string_io(&q, &mut mem, &mut dev);
    assert_eq!((r.status, r.done), (StringIoStatus::OffsetWrap, 0));
}

#[test]
fn a_bad_size_does_nothing() {
    let mut dev = Dev::default();
    let r = run_string_io(&req(false, 3, true, false, 5, 0), &mut Wide, &mut dev);
    assert_eq!((r.status, r.done, r.rcx), (StringIoStatus::BadSize, 0, 5));
    assert_eq!(dev.ins, 0);
}

#[test]
fn hostile_registers_never_panic_or_exceed_the_cap() {
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let widths = [AddrWidth::Bits16, AddrWidth::Bits32, AddrWidth::Bits64];
    for _ in 0..5000 {
        let q = StringIoRequest {
            port: 0x1f0,
            write: next() & 1 == 1,
            size: [1, 2, 4, 3, 0, 8][usize::try_from(next() % 6).unwrap()],
            rep: next() & 1 == 1,
            df: next() & 1 == 1,
            addr_width: widths[usize::try_from(next() % 3).unwrap()],
            rcx: next(),
            rsi: next(),
            rdi: next(),
            seg_base: if next() & 1 == 1 { next() } else { 0 },
        };
        let mut dev = Dev::default();
        let r = run_string_io(&q, &mut Wide, &mut dev);
        assert!(r.done <= MAX_STRING_ELEMENTS);
        assert!(u64::from(dev.ins) + u64::try_from(dev.outs.len()).unwrap() <= MAX_STRING_ELEMENTS);
    }
}
