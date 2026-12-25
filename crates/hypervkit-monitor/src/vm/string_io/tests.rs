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

// ---------------------------------------------------------------------------------------------------------------------
// The adapter: exit context + RFLAGS -> request -> registers written back. No partition: a scripted hypervisor.
// ---------------------------------------------------------------------------------------------------------------------

mod adapter {
    use super::*;
    use crate::clock::ManualClock;
    use crate::vm::Ending;
    use crate::vm::monitor::{Monitor, Step};
    use hypervkit_whv::{
        EXIT_IO_PORT, ExitContext, GuestMemory, InterruptControl, REG_PENDING_EVENT, Run,
        SegmentInfo, TranslateFlags, TranslateResult, Translation,
    };
    use std::sync::{Arc, Mutex};

    const RIP: u64 = 0x4000;
    const NEXT: u64 = RIP + 2;
    /// 32-bit protected mode with paging off: `Cr0Pe`, and a `Default` code segment.
    const PM32: u16 = 4;
    const CS32: u16 = 0xc09b;

    /// A hypervisor that reports `RFLAGS` and `CR0` and records every register write.
    struct Hv {
        rflags: u64,
        cr0: u64,
        fail_get: bool,
        fail_set: bool,
        gets: Mutex<u32>,
        /// Linear page number to physical page number; anything else is not present.
        map: std::collections::BTreeMap<u64, u64>,
        translations: Mutex<Vec<(u64, TranslateFlags)>>,
        sets: Mutex<Vec<Vec<(u32, u64)>>>,
    }

    impl Hv {
        fn new(df: bool) -> Self {
            Self {
                rflags: 2 | (u64::from(df) << 10),
                cr0: 0x11,
                fail_get: false,
                fail_set: false,
                gets: Mutex::new(0),
                map: std::collections::BTreeMap::new(),
                translations: Mutex::new(Vec::new()),
                sets: Mutex::new(Vec::new()),
            }
        }
        fn last(&self) -> Vec<(u32, u64)> {
            self.sets
                .lock()
                .unwrap()
                .last()
                .cloned()
                .unwrap_or_default()
        }
        fn writes(&self) -> usize {
            self.sets.lock().unwrap().len()
        }
    }

    impl Hypervisor for Hv {
        fn run_once(&self, _vp: u32) -> Result<Run, HResult> {
            Err(HResult(-1))
        }
        fn cancel(&self, _vp: u32) {}
        fn set_registers(
            &self,
            _vp: u32,
            registers: &[(u32, RegisterValue)],
        ) -> Result<(), HResult> {
            self.sets
                .lock()
                .unwrap()
                .push(registers.iter().map(|r| (r.0, r.1.as_u64())).collect());
            if self.fail_set {
                Err(HResult(-5))
            } else {
                Ok(())
            }
        }
        fn post_synic_message(&self, _: u32, _: u32, _: &[u8]) -> Result<(), HResult> {
            Err(HResult(-1))
        }
        fn signal_synic_event(&self, _: u32, _: u8, _: u16) -> Result<bool, HResult> {
            Err(HResult(-1))
        }
        fn get_registers(&self, _vp: u32, names: &[u32]) -> Result<Vec<RegisterValue>, HResult> {
            *self.gets.lock().unwrap() += 1;
            if self.fail_get {
                return Err(HResult(-7));
            }
            Ok(names
                .iter()
                .map(|n| match *n {
                    reg::RFLAGS => RegisterValue::from_u64(self.rflags),
                    reg::CR0 => RegisterValue::from_u64(self.cr0),
                    _ => RegisterValue::from_u64(0),
                })
                .collect())
        }
        fn translate_gva(
            &self,
            _vp: u32,
            gva: u64,
            flags: TranslateFlags,
        ) -> Result<Translation, HResult> {
            self.translations.lock().unwrap().push((gva, flags));
            Ok(match self.map.get(&(gva >> 12)) {
                Some(page) => Translation {
                    result: TranslateResult::Success,
                    gpa: (page << 12) | (gva & 0xfff),
                },
                None => Translation {
                    result: TranslateResult::PageNotPresent,
                    gpa: 0,
                },
            })
        }
        fn request_interrupt(&self, _c: InterruptControl) -> Result<(), HResult> {
            Err(HResult(-1))
        }
    }

    /// Builder for a context: the 12 union words, then the VP context.
    #[derive(Clone)]
    struct Ctx {
        write: bool,
        size_raw: u8,
        string: bool,
        rep: bool,
        port: u16,
        rcx: u64,
        rsi: u64,
        rdi: u64,
        ds_base: u64,
        es_base: u64,
        prefixes: Vec<u8>,
        state: u16,
        cs_attr: u16,
    }

    impl Ctx {
        fn ins(size: u8, port: u16, rep: bool, rcx: u64, rdi: u64) -> Self {
            Self {
                write: false,
                size_raw: size,
                string: true,
                rep,
                port,
                rcx,
                rsi: 0x7777,
                rdi,
                ds_base: 0,
                es_base: 0,
                prefixes: Vec::new(),
                state: PM32,
                cs_attr: CS32,
            }
        }
        fn outs(size: u8, port: u16, rep: bool, rcx: u64, rsi: u64) -> Self {
            Self {
                write: true,
                rsi,
                rdi: 0x8888,
                ..Self::ins(size, port, rep, rcx, 0)
            }
        }
        fn words(&self) -> [u64; 12] {
            let mut b = [0u8; 96];
            b[0] = u8::try_from(self.prefixes.len() + 1).unwrap();
            b[4..4 + self.prefixes.len()].copy_from_slice(&self.prefixes);
            b[4 + self.prefixes.len()] = if self.write { 0x6e } else { 0x6c };
            let info = u32::from(self.write)
                | u32::from(self.size_raw) << 1
                | u32::from(self.string) << 4
                | u32::from(self.rep) << 5;
            b[20..24].copy_from_slice(&info.to_le_bytes());
            b[24..26].copy_from_slice(&self.port.to_le_bytes());
            b[32..40].copy_from_slice(&0x5555u64.to_le_bytes());
            b[40..48].copy_from_slice(&self.rcx.to_le_bytes());
            b[48..56].copy_from_slice(&self.rsi.to_le_bytes());
            b[56..64].copy_from_slice(&self.rdi.to_le_bytes());
            b[64..72].copy_from_slice(&self.ds_base.to_le_bytes());
            b[72..76].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
            b[78..80].copy_from_slice(&0xc093u16.to_le_bytes());
            b[80..88].copy_from_slice(&self.es_base.to_le_bytes());
            b[88..92].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
            b[94..96].copy_from_slice(&0xc093u16.to_le_bytes());
            core::array::from_fn(|i| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap()))
        }
        fn context(&self) -> IoPortContext {
            IoPortContext::decode(&self.words())
                .unwrap()
                .with_vp_context(
                    self.state,
                    SegmentInfo {
                        base: 0,
                        limit: u32::MAX,
                        selector: 0x10,
                        attributes: self.cs_attr,
                    },
                )
        }
        /// The 224-byte exit context the platform would write for this access.
        fn exit(&self) -> ExitContext {
            let mut bytes = [0u8; 224];
            bytes[0..4].copy_from_slice(&EXIT_IO_PORT.to_le_bytes());
            bytes[8..10].copy_from_slice(&self.state.to_le_bytes());
            // InstructionLength is bits 16 to 19 of word 1: byte 10 low nibble.
            bytes[10] = 2;
            bytes[16..24].copy_from_slice(&0u64.to_le_bytes());
            bytes[24..28].copy_from_slice(&u32::MAX.to_le_bytes());
            bytes[28..30].copy_from_slice(&0x10u16.to_le_bytes());
            bytes[30..32].copy_from_slice(&self.cs_attr.to_le_bytes());
            bytes[32..40].copy_from_slice(&RIP.to_le_bytes());
            for (i, w) in self.words().iter().enumerate() {
                bytes[48 + i * 8..56 + i * 8].copy_from_slice(&w.to_le_bytes());
            }
            ExitContext::from_bytes(&bytes)
        }
    }

    fn answer(
        hv: &Hv,
        ctx: &Ctx,
        mem: &mut dyn StringMemory,
        dev: &mut dyn StringPort,
    ) -> Result<Result<StringIoSummary, HResult>, String> {
        answer_string_io(hv, 0, NEXT, &ctx.context(), mem, dev)
    }

    /// A paged memory: only the listed 4 KiB pages exist.
    struct Paged {
        pages: std::collections::BTreeMap<u64, Vec<u8>>,
    }

    impl Paged {
        fn with(pages: &[u64]) -> Self {
            Self {
                pages: pages.iter().map(|p| (*p, vec![0u8; 4096])).collect(),
            }
        }
        fn byte(&self, addr: u64) -> Option<&u8> {
            self.pages
                .get(&(addr >> 12))?
                .get(usize::try_from(addr & 0xfff).ok()?)
        }
        fn mapped(&self, addr: u64, len: usize) -> bool {
            (0..len as u64).all(|i| self.byte(addr + i).is_some())
        }
    }

    impl StringMemory for Paged {
        fn read(&mut self, addr: u64, out: &mut [u8]) -> Result<(), MemFault> {
            if !self.mapped(addr, out.len()) {
                return Err(MemFault);
            }
            for (i, o) in out.iter_mut().enumerate() {
                *o = *self.byte(addr + i as u64).unwrap();
            }
            Ok(())
        }
        fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), MemFault> {
            if !self.mapped(addr, data.len()) {
                return Err(MemFault);
            }
            for (i, d) in data.iter().enumerate() {
                let a = addr + i as u64;
                self.pages.get_mut(&(a >> 12)).unwrap()[usize::try_from(a & 0xfff).unwrap()] = *d;
            }
            Ok(())
        }
    }

    // ---- request_from_context -------------------------------------------------------------------------------------

    #[test]
    fn the_request_carries_the_context_fields() {
        let mut c = Ctx::outs(2, 0x1f0, true, 9, 0x1234);
        c.ds_base = 0x1000;
        c.es_base = 0x2000;
        let r = request_from_context(&c.context(), true).unwrap();
        assert_eq!(
            r,
            StringIoRequest {
                port: 0x1f0,
                write: true,
                size: 2,
                rep: true,
                df: true,
                addr_width: AddrWidth::Bits32,
                rcx: 9,
                rsi: 0x1234,
                rdi: 0x8888,
                seg_base: 0x1000,
            }
        );
        // `ins` stores through Es.
        c.write = false;
        assert_eq!(
            request_from_context(&c.context(), false).unwrap().seg_base,
            0x2000
        );
    }

    #[test]
    fn refusals_name_the_reason() {
        let mut c = Ctx::ins(2, 0x1f0, true, 1, 0);
        c.string = false;
        assert_eq!(
            request_from_context(&c.context(), false),
            Err(StringIoRefusal::NotString)
        );
        for raw in [0u8, 3, 5, 6, 7] {
            let c = Ctx::ins(raw, 0x1f0, true, 1, 0);
            assert_eq!(
                request_from_context(&c.context(), false),
                Err(StringIoRefusal::BadSize(raw))
            );
        }
        // Fs and Gs overrides on outs are refused; Cs and Ss too outside 64-bit mode.
        for (byte, seg) in [
            (0x64, SegmentOverride::Fs),
            (0x65, SegmentOverride::Gs),
            (0x2e, SegmentOverride::Cs),
            (0x36, SegmentOverride::Ss),
        ] {
            let mut c = Ctx::outs(1, 0x3f8, false, 0, 0);
            c.prefixes = vec![byte];
            assert_eq!(
                request_from_context(&c.context(), false),
                Err(StringIoRefusal::SegmentOverride(seg))
            );
            // `ins` is not affected by an override.
            let mut c = Ctx::ins(1, 0x3f8, false, 0, 0);
            c.prefixes = vec![byte];
            assert!(request_from_context(&c.context(), false).is_ok());
        }
        // Ds and Es overrides select their bases.
        let mut c = Ctx::outs(1, 0x3f8, false, 0, 0);
        c.ds_base = 0x10;
        c.es_base = 0x20;
        c.prefixes = vec![0x26];
        assert_eq!(
            request_from_context(&c.context(), false).unwrap().seg_base,
            0x20
        );
        c.prefixes = vec![0x3e];
        assert_eq!(
            request_from_context(&c.context(), false).unwrap().seg_base,
            0x10
        );
        assert!(StringIoRefusal::BadSize(3).to_string().contains('3'));
    }

    #[test]
    fn in_64_bit_mode_the_bases_are_zero_and_the_width_is_64() {
        let mut c = Ctx::outs(1, 0x3f8, true, 4, 0x1000);
        c.state = 0x14; // Cr0Pe | EferLma
        c.cs_attr = 0xa09b; // Long
        c.ds_base = 0xdead_0000;
        let r = request_from_context(&c.context(), false).unwrap();
        assert_eq!((r.addr_width, r.seg_base), (AddrWidth::Bits64, 0));
        // Cs and Ss overrides are ignored there; Fs and Gs still refused.
        c.prefixes = vec![0x2e];
        assert!(request_from_context(&c.context(), false).is_ok());
        c.prefixes = vec![0x64];
        assert!(request_from_context(&c.context(), false).is_err());
        // 0x67 gives 32-bit addresses.
        c.prefixes = vec![0x67];
        assert_eq!(
            request_from_context(&c.context(), false)
                .unwrap()
                .addr_width,
            AddrWidth::Bits32
        );
    }

    // ---- answer_string_io ------------------------------------------------------------------------------------------

    #[test]
    fn rep_insw_of_256_words_fills_memory_and_advances_the_registers() {
        let hv = Hv::new(false);
        let mut mem = Mem::new(0, 0x10000);
        let mut dev = Dev::default();
        let c = Ctx::ins(2, 0x1f0, true, 256, 0x2000);
        let done = answer(&hv, &c, &mut mem, &mut dev).unwrap().unwrap();
        assert_eq!(
            done,
            StringIoSummary {
                elements: 256,
                cap_reached: false,
                page_fault: false
            }
        );
        assert_eq!(dev.ins, 256);
        for i in 0..256usize {
            let at = 0x2000 + 2 * i;
            assert_eq!(
                &mem.bytes[at..at + 2],
                &(u16::try_from(i + 1).unwrap()).to_le_bytes()
            );
        }
        assert_eq!(
            mem.bytes[0x2000 + 512],
            0,
            "one element past the end untouched"
        );
        assert_eq!(
            hv.last(),
            [(reg::RCX, 0), (reg::RDI, 0x2200), (reg::RIP, NEXT)]
        );
        assert_eq!(hv.writes(), 1);
    }

    #[test]
    fn rep_outsb_sends_the_bytes_in_order_and_leaves_rdi_alone() {
        let hv = Hv::new(false);
        let mut mem = Mem::new(0, 0x1000);
        mem.bytes[0x100..0x105].copy_from_slice(b"hello");
        let mut dev = Dev::default();
        let c = Ctx::outs(1, 0x3f8, true, 5, 0x100);
        answer(&hv, &c, &mut mem, &mut dev).unwrap().unwrap();
        let sent: Vec<u32> = dev.outs.iter().map(|o| o.2).collect();
        assert_eq!(
            sent,
            b"hello".iter().map(|b| u32::from(*b)).collect::<Vec<_>>()
        );
        assert!(dev.outs.iter().all(|o| o.0 == 0x3f8 && o.1 == 1));
        assert_eq!(
            hv.last(),
            [(reg::RCX, 0), (reg::RSI, 0x105), (reg::RIP, NEXT)]
        );
    }

    #[test]
    fn without_rep_one_element_moves_and_rcx_is_not_written() {
        let hv = Hv::new(false);
        let mut mem = Mem::new(0, 0x1000);
        let mut dev = Dev::default();
        let c = Ctx::ins(4, 0x1f0, false, 99, 0x40);
        answer(&hv, &c, &mut mem, &mut dev).unwrap().unwrap();
        assert_eq!(dev.ins, 1);
        assert_eq!(hv.last(), [(reg::RDI, 0x44), (reg::RIP, NEXT)]);
    }

    #[test]
    fn the_direction_flag_comes_from_rflags_and_steps_down() {
        let hv = Hv::new(true);
        let mut mem = Mem::new(0, 0x1000);
        let mut dev = Dev::default();
        let c = Ctx::ins(1, 0x1f0, true, 3, 0x102);
        answer(&hv, &c, &mut mem, &mut dev).unwrap().unwrap();
        assert_eq!(
            &mem.bytes[0x100..0x103],
            &[3, 2, 1],
            "first element at the highest address"
        );
        assert_eq!(
            hv.last(),
            [(reg::RCX, 0), (reg::RDI, 0xff), (reg::RIP, NEXT)]
        );
    }

    #[test]
    fn a_zero_count_touches_nothing_and_still_advances_rip() {
        let hv = Hv::new(false);
        let mut mem = Mem::new(0, 0x100);
        let mut dev = Dev::default();
        let c = Ctx::ins(2, 0x1f0, true, 0, 0x10);
        let done = answer(&hv, &c, &mut mem, &mut dev).unwrap().unwrap();
        assert_eq!(done.elements, 0);
        assert_eq!(dev.ins, 0);
        assert!(mem.bytes.iter().all(|b| *b == 0));
        assert_eq!(
            hv.last(),
            [(reg::RCX, 0), (reg::RDI, 0x10), (reg::RIP, NEXT)]
        );
    }

    #[test]
    fn a_count_above_the_cap_leaves_rip_for_the_guest_to_reexecute() {
        let hv = Hv::new(false);
        let mut mem = Mem::new(0, 0x10000);
        let mut dev = Dev::default();
        let c = Ctx::ins(1, 0x1f0, true, MAX_STRING_ELEMENTS + 904, 0x100);
        let done = answer(&hv, &c, &mut mem, &mut dev).unwrap().unwrap();
        assert_eq!(
            done,
            StringIoSummary {
                elements: MAX_STRING_ELEMENTS,
                cap_reached: true,
                page_fault: false
            }
        );
        assert_eq!(dev.ins, u32::try_from(MAX_STRING_ELEMENTS).unwrap());
        let w = hv.last();
        assert_eq!(
            w,
            [(reg::RCX, 904), (reg::RDI, 0x100 + MAX_STRING_ELEMENTS)]
        );
        assert!(w.iter().all(|r| r.0 != reg::RIP), "RIP is not written");
    }

    #[test]
    fn a_fault_midway_ends_the_run_without_writing_registers() {
        let hv = Hv::new(false);
        let mut mem = Mem::new(0, 0x108); // room for 8 bytes at 0x100
        let mut dev = Dev::default();
        let c = Ctx::ins(1, 0x1f0, true, 20, 0x100);
        let why = answer(&hv, &c, &mut mem, &mut dev).unwrap_err();
        assert!(why.contains("stopped after 8 of 20"), "{why}");
        assert!(why.contains("MemoryFault"), "{why}");
        assert_eq!(&mem.bytes[0x100..0x108], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(dev.ins, 9, "the ninth read happened and its value is lost");
        assert_eq!(hv.writes(), 0);
    }

    #[test]
    fn crossing_a_page_boundary_works_and_a_missing_page_faults_there() {
        // Both pages mapped: a dword at 0xffe straddles them and lands in both.
        let hv = Hv::new(false);
        let mut mem = Paged::with(&[0, 1]);
        let mut dev = Dev {
            next: 0x0403_0200,
            ..Dev::default()
        };
        answer(
            &hv,
            &Ctx::ins(4, 0x1f0, false, 0, 0xffe),
            &mut mem,
            &mut dev,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            [0xffe, 0xfff, 0x1000, 0x1001].map(|a| *mem.byte(a).unwrap()),
            [1, 2, 3, 4]
        );
        // Page 1 missing: words at 0xff8..0x1000 fit (4), the fifth faults at 0x1000, nothing is half-written.
        let hv = Hv::new(false);
        let mut mem = Paged::with(&[0]);
        let mut dev = Dev::default();
        let why = answer(&hv, &Ctx::ins(2, 0x1f0, true, 8, 0xff8), &mut mem, &mut dev).unwrap_err();
        assert!(why.contains("stopped after 4 of 8"), "{why}");
        assert_eq!(hv.writes(), 0);
        // A dword straddling into the missing page writes none of its bytes.
        let mut mem = Paged::with(&[0]);
        let mut dev = Dev::default();
        assert!(
            answer(
                &Hv::new(false),
                &Ctx::ins(4, 0x1f0, false, 0, 0xffe),
                &mut mem,
                &mut dev
            )
            .is_err()
        );
        assert_eq!(*mem.byte(0xffe).unwrap(), 0);
        assert_eq!(*mem.byte(0xfff).unwrap(), 0);
        // `outs` from a missing page faults the same way.
        let mut mem = Paged::with(&[0]);
        let mut dev = Dev::default();
        assert!(
            answer(
                &Hv::new(false),
                &Ctx::outs(1, 0x3f8, true, 4, 0x1ffe),
                &mut mem,
                &mut dev
            )
            .is_err()
        );
        assert!(dev.outs.is_empty());
    }

    #[test]
    fn a_wrap_of_the_address_width_ends_the_run() {
        let hv = Hv::new(false);
        let mut mem = Mem::new(0, 0x100);
        let mut dev = Dev::default();
        let c = Ctx::outs(1, 0x3f8, true, 4, 0xffff_fffe);
        let why = answer(&hv, &c, &mut mem, &mut dev).unwrap_err();
        assert!(
            why.contains("OffsetWrap") || why.contains("MemoryFault"),
            "{why}"
        );
        assert_eq!(hv.writes(), 0);
    }

    #[test]
    fn the_sixteen_bit_registers_keep_their_upper_bits() {
        let hv = Hv::new(false);
        let mut mem = Mem::new(0, 0x10000);
        let mut dev = Dev::default();
        let mut c = Ctx::ins(1, 0x1f0, true, 0xabcd_0002, 0x1_0000_0010);
        c.state = 0; // real mode: 16-bit addresses
        answer(&hv, &c, &mut mem, &mut dev).unwrap().unwrap();
        assert_eq!(
            hv.last(),
            [
                (reg::RCX, 0xabcd_0000),
                (reg::RDI, 0x1_0000_0012),
                (reg::RIP, NEXT)
            ]
        );
        assert_eq!(&mem.bytes[0x10..0x12], &[1, 2]);
    }

    #[test]
    fn register_failures_are_refused_before_any_device_access() {
        let mut mem = Mem::new(0, 0x100);
        let mut dev = Dev::default();
        let c = Ctx::ins(1, 0x1f0, true, 4, 0);
        let mut hv = Hv::new(false);
        hv.fail_get = true;
        assert!(
            answer(&hv, &c, &mut mem, &mut dev)
                .unwrap_err()
                .contains("RFLAGS")
        );
        assert_eq!(dev.ins, 0);
        // A refused write-back is the platform's failure, not a refusal.
        let mut hv = Hv::new(false);
        hv.fail_set = true;
        assert_eq!(
            answer(&hv, &c, &mut mem, &mut dev).unwrap(),
            Err(HResult(-5))
        );
    }

    #[test]
    fn hostile_contexts_never_panic_and_never_exceed_the_cap_or_three_register_writes() {
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..3000 {
            let mut words: [u64; 12] = core::array::from_fn(|_| next());
            // Keep the string bit set half the time so both paths run.
            if next() & 1 == 1 {
                words[2] |= 1 << 36;
            }
            let ctx = IoPortContext::decode(&words).unwrap().with_vp_context(
                u16::try_from(next() & 0xff).unwrap(),
                SegmentInfo {
                    base: next(),
                    limit: 0,
                    selector: 0,
                    attributes: u16::try_from(next() & 0xffff).unwrap(),
                },
            );
            let mut hv = Hv::new(next() & 1 == 1);
            hv.cr0 = next() & 0x7fff_ffff;
            let mut mem = Mem::new(0, 0x4000);
            let mut dev = Dev::default();
            let result = answer_string_io(&hv, 0, NEXT, &ctx, &mut mem, &mut dev);
            assert!(
                u64::from(dev.ins) + u64::try_from(dev.outs.len()).unwrap() <= MAX_STRING_ELEMENTS
            );
            if let Ok(Ok(done)) = result {
                assert!(done.elements <= MAX_STRING_ELEMENTS);
                assert!(hv.last().len() <= 3);
            }
        }
    }

    // ---- the monitor path ------------------------------------------------------------------------------------------

    fn monitor() -> Monitor {
        Monitor::new(
            GuestMemory::new(1 << 20).unwrap(),
            Arc::new(ManualClock::new()),
            1,
        )
    }

    #[test]
    fn rep_outsb_to_the_uart_through_the_monitor_prints_the_text() {
        let hv = Hv::new(false);
        let mut m = monitor();
        assert!(m.memory.write(0x300, b"login: "));
        let c = Ctx::outs(1, 0x3f8, true, 7, 0x300);
        assert_eq!(m.handle_exit(&hv, 0, &c.exit()), Step::Continue);
        assert_eq!(m.bus.uart().output(), b"login: ");
        assert_eq!(m.bus.counts().get(&0x3f8), Some(&7));
        assert_eq!(
            hv.last(),
            [(reg::RCX, 0), (reg::RSI, 0x307), (reg::RIP, RIP + 2)]
        );
    }

    #[test]
    fn rep_insb_from_an_unclaimed_port_reads_all_ones_into_guest_memory() {
        let hv = Hv::new(false);
        let mut m = monitor();
        let c = Ctx::ins(1, 0x1f0, true, 3, 0x500);
        assert_eq!(m.handle_exit(&hv, 0, &c.exit()), Step::Continue);
        assert_eq!(m.memory.read(0x500, 4).unwrap(), [0xff, 0xff, 0xff, 0]);
        assert_eq!(
            hv.last(),
            [(reg::RCX, 0), (reg::RDI, 0x503), (reg::RIP, RIP + 2)]
        );
    }

    #[test]
    fn a_string_exit_that_cannot_be_answered_ends_the_run_as_unhandled() {
        let hv = Hv::new(false);
        let mut m = monitor();
        // Memory fault: outs from beyond the 1 MiB block.
        let c = Ctx::outs(1, 0x3f8, true, 2, 0x10_0000);
        match m.handle_exit(&hv, 0, &c.exit()) {
            Step::End(Ending::Unhandled(text)) => assert!(text.contains("MemoryFault"), "{text}"),
            other => panic!("{other:?}"),
        }
        // A size the field cannot hold as a width.
        let c = Ctx::outs(3, 0x3f8, true, 2, 0x100);
        assert!(matches!(
            m.handle_exit(&hv, 0, &c.exit()),
            Step::End(Ending::Unhandled(_))
        ));
        assert_eq!(hv.writes(), 0);
    }

    #[test]
    fn a_scalar_port_exit_never_reads_registers_or_takes_the_string_path() {
        let hv = Hv::new(false);
        let mut m = monitor();
        // `out dx, al` of 'x' to the UART: StringOp clear. RAX is in the union; the answer is RAX and RIP only.
        let mut c = Ctx::outs(1, 0x3f8, false, 0, 0);
        c.string = false;
        let mut e = c.exit();
        e.union_words[4] = u64::from(b'x');
        assert_eq!(m.handle_exit(&hv, 0, &e), Step::Continue);
        assert_eq!(*hv.gets.lock().unwrap(), 0);
        assert_eq!(
            hv.last().iter().map(|r| r.0).collect::<Vec<_>>(),
            [reg::RAX, reg::RIP]
        );
        assert_eq!(m.bus.uart().output(), b"x");
    }

    // ---- paging on -------------------------------------------------------------------------------------------------------

    mod paging {
        use super::*;

        fn paged(map: &[(u64, u64)]) -> Hv {
            let mut hv = Hv::new(false);
            hv.cr0 |= 1 << 31;
            hv.map = map.iter().copied().collect();
            hv
        }

        fn read_flags() -> TranslateFlags {
            TranslateFlags::VALIDATE_READ.union(TranslateFlags::SET_PAGE_TABLE_BITS)
        }

        fn write_flags() -> TranslateFlags {
            TranslateFlags::VALIDATE_WRITE.union(TranslateFlags::SET_PAGE_TABLE_BITS)
        }

        #[test]
        fn rep_insw_stores_at_the_translated_address_and_translates_once_per_page() {
            // Linear page 0xc0100 is physical page 2.
            let hv = paged(&[(0xc0100, 2)]);
            let mut mem = Paged::with(&[2]);
            let mut dev = Dev::default();
            let c = Ctx::ins(2, 0x1f0, true, 4, 0xc010_0010);
            answer(&hv, &c, &mut mem, &mut dev).unwrap().unwrap();
            for (i, want) in (1u8..=4).enumerate() {
                assert_eq!(mem.byte(0x2010 + 2 * i as u64), Some(&want));
            }
            assert_eq!(
                *hv.translations.lock().unwrap(),
                [(0xc010_0010, write_flags())]
            );
            assert!(hv.last().contains(&(reg::RDI, 0xc010_0018)));
        }

        #[test]
        fn rep_outsw_loads_from_the_translated_address_for_reading() {
            let hv = paged(&[(0x10, 3)]);
            let mut mem = Paged::with(&[3]);
            mem.write(0x3000, &[0x34, 0x12, 0x78, 0x56]).unwrap();
            let mut dev = Dev::default();
            let c = Ctx::outs(2, 0x1f0, true, 2, 0x1_0000);
            answer(&hv, &c, &mut mem, &mut dev).unwrap().unwrap();
            assert_eq!(dev.outs, [(0x1f0, 2, 0x1234), (0x1f0, 2, 0x5678)]);
            assert_eq!(*hv.translations.lock().unwrap(), [(0x1_0000, read_flags())]);
        }

        #[test]
        fn an_element_straddling_two_pages_is_split_between_their_frames() {
            // Consecutive linear pages in frames that are neither adjacent nor in order.
            let hv = paged(&[(0x10, 7), (0x11, 4)]);
            let mut mem = Paged::with(&[4, 7]);
            let mut dev = Dev {
                next: 0x4433_2210,
                ..Dev::default()
            };
            let c = Ctx::ins(4, 0x1f0, false, 0, 0x1_0ffe);
            answer(&hv, &c, &mut mem, &mut dev).unwrap().unwrap();
            assert_eq!(mem.byte(0x7ffe), Some(&0x11));
            assert_eq!(mem.byte(0x7fff), Some(&0x22));
            assert_eq!(mem.byte(0x4000), Some(&0x33));
            assert_eq!(mem.byte(0x4001), Some(&0x44));
        }

        #[test]
        fn a_page_that_does_not_translate_faults_the_guest_with_the_progress_kept() {
            let hv = paged(&[(0x10, 1)]);
            let mut mem = Paged::with(&[1]);
            let mut dev = Dev {
                next: 0x0100,
                ..Dev::default()
            };
            let c = Ctx::ins(2, 0x1f0, true, 4, 0x1_0ffd);
            answer(&hv, &c, &mut mem, &mut dev).unwrap().unwrap();
            assert_eq!(mem.byte(0x1ffd), Some(&0x01));
            assert_eq!(mem.byte(0x1fff), Some(&0), "no partial element");
            assert_eq!(
                dev.ins, 1,
                "the port is not read for the element that faults"
            );
            // `#PF` for a supervisor write to a page that is not present; `Rip` stays on the instruction.
            assert_eq!(
                hv.last(),
                [
                    (reg::RCX, 3),
                    (reg::RDI, 0x1_0fff),
                    (reg::CR2, 0x1_1000),
                    (REG_PENDING_EVENT, page_fault_event(2)),
                ]
            );
        }

        #[test]
        fn outs_from_a_page_that_does_not_translate_faults_the_guest_as_a_read_from_ring_3() {
            let hv = paged(&[]);
            let mut mem = Paged::with(&[1]);
            let mut dev = Dev::default();
            let mut c = Ctx::outs(2, 0x1f0, true, 2, 0x1_0000);
            c.state |= 3; // CPL 3
            answer(&hv, &c, &mut mem, &mut dev).unwrap().unwrap();
            assert!(dev.outs.is_empty());
            assert_eq!(
                hv.last(),
                [
                    (reg::RCX, 2),
                    (reg::RSI, 0x1_0000),
                    (reg::CR2, 0x1_0000),
                    (REG_PENDING_EVENT, page_fault_event(4)),
                ]
            );
        }

        #[test]
        fn a_page_fault_through_the_monitor_holds_back_the_next_external_interrupt() {
            let hv = paged(&[]);
            let mut m = monitor();
            let c = Ctx::outs(1, 0x3f8, true, 1, 0x300);
            assert_eq!(m.handle_exit(&hv, 0, &c.exit()), Step::Continue);
            assert!(m.fault_pending);
            assert!(hv.last().iter().all(|w| w.0 != reg::RIP));
        }

        /// The low 64 bits of the pending-event register for `#PF` with `code`.
        fn page_fault_event(code: u64) -> u64 {
            1 | (1 << 8) | (14 << 16) | (code << 32)
        }

        #[test]
        fn a_straddling_element_with_its_second_frame_outside_memory_writes_neither_half() {
            let hv = paged(&[(0x10, 1), (0x11, 9)]);
            let mut mem = Paged::with(&[1]);
            let mut dev = Dev {
                next: 0x0100,
                ..Dev::default()
            };
            let c = Ctx::ins(2, 0x1f0, false, 0, 0x1_0fff);
            answer(&hv, &c, &mut mem, &mut dev).unwrap_err();
            assert_eq!(mem.byte(0x1fff), Some(&0));
        }

        #[test]
        fn a_translation_outside_guest_memory_ends_the_run() {
            let hv = paged(&[(0x10, 9)]);
            let mut mem = Paged::with(&[1]);
            let mut dev = Dev::default();
            let c = Ctx::ins(2, 0x1f0, true, 1, 0x1_0000);
            let why = answer(&hv, &c, &mut mem, &mut dev).unwrap_err();
            assert!(why.contains("MemoryFault"), "{why}");
        }

        #[test]
        fn a_32_bit_linear_address_wraps_at_4_gib() {
            let hv = paged(&[(0, 1)]);
            let mut mem = Paged::with(&[1]);
            let mut dev = Dev::default();
            let mut c = Ctx::ins(1, 0x1f0, false, 0, 0x20);
            c.es_base = 0xffff_fff0;
            answer(&hv, &c, &mut mem, &mut dev).unwrap().unwrap();
            assert_eq!(mem.byte(0x1010), Some(&1));
        }

        #[test]
        fn paging_off_never_translates() {
            let hv = Hv::new(false);
            let mut mem = Mem::new(0, 0x100);
            let mut dev = Dev::default();
            let c = Ctx::ins(1, 0x1f0, true, 4, 0);
            answer(&hv, &c, &mut mem, &mut dev).unwrap().unwrap();
            assert!(hv.translations.lock().unwrap().is_empty());
        }
    }
}
