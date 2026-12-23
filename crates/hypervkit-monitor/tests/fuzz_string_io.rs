//! Seeded, deterministic, dependency-free differential fuzz of `hypervkit_monitor::vm::string_io::run_string_io`
//! against a naive reference written with 128-bit signed arithmetic.
//!
//! Random requests (every address width, direction flag, `rep` or not, element sizes 1, 2, 4 and a bad one, counts
//! from 0 to far over the cap, index registers at and across the edge of the address width, a segment base near
//! the top of the 64-bit space) over a small memory window that faults outside itself. The result (registers,
//! element count, status), the bytes that reached memory, and the values that reached the port must equal the
//! reference; and the work is bounded by `MAX_STRING_ELEMENTS`.
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::items_after_statements,
    clippy::doc_markdown
)]

use hypervkit_monitor::vm::string_io::{
    AddrWidth, MAX_STRING_ELEMENTS, MemFault, StringIoRequest, StringIoStatus, StringMemory,
    StringPort, run_string_io,
};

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
    fn pick<T: Copy>(&mut self, v: &[T]) -> T {
        v[usize::try_from(self.below(v.len() as u64)).unwrap()]
    }
}

/// A window `[lo, lo + bytes.len())` of guest memory; everything else faults.
struct Window {
    lo: u64,
    bytes: Vec<u8>,
    writes: Vec<(u64, Vec<u8>)>,
}

impl Window {
    fn index(&self, addr: u64, len: usize) -> Option<usize> {
        let off = addr.checked_sub(self.lo)?;
        let off = usize::try_from(off).ok()?;
        (off.checked_add(len)? <= self.bytes.len()).then_some(off)
    }
}

impl StringMemory for Window {
    fn read(&mut self, addr: u64, out: &mut [u8]) -> Result<(), MemFault> {
        let off = self.index(addr, out.len()).ok_or(MemFault)?;
        out.copy_from_slice(&self.bytes[off..off + out.len()]);
        Ok(())
    }
    fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), MemFault> {
        let off = self.index(addr, data.len()).ok_or(MemFault)?;
        self.bytes[off..off + data.len()].copy_from_slice(data);
        self.writes.push((addr, data.to_vec()));
        Ok(())
    }
}

#[derive(Default)]
struct Port {
    next_in: u32,
    ins: Vec<(u16, u8)>,
    outs: Vec<(u16, u8, u32)>,
}

impl StringPort for Port {
    fn port_in(&mut self, port: u16, size: u8) -> u32 {
        self.ins.push((port, size));
        self.next_in = self
            .next_in
            .wrapping_mul(0x9E37_79B1)
            .wrapping_add(0x7F4A_7C15);
        self.next_in
    }
    fn port_out(&mut self, port: u16, size: u8, value: u32) {
        self.outs.push((port, size, value));
    }
}

fn mask(w: AddrWidth) -> u64 {
    match w {
        AddrWidth::Bits16 => 0xffff,
        AddrWidth::Bits32 => 0xffff_ffff,
        AddrWidth::Bits64 => u64::MAX,
    }
}

fn merge(w: AddrWidth, old: u64, v: u64) -> u64 {
    match w {
        AddrWidth::Bits16 => (old & !0xffff) | (v & 0xffff),
        _ => v & mask(w),
    }
}

/// What the instruction does, element by element, in signed 128-bit arithmetic.
struct Expect {
    rcx: u64,
    rsi: u64,
    rdi: u64,
    done: u64,
    status: StringIoStatus,
}

fn reference(req: &StringIoRequest, mem: &mut Window, dev: &mut Port) -> Expect {
    let m = u128::from(mask(req.addr_width));
    let bad = Expect {
        rcx: req.rcx,
        rsi: req.rsi,
        rdi: req.rdi,
        done: 0,
        status: StringIoStatus::BadSize,
    };
    if !matches!(req.size, 1 | 2 | 4) {
        return bad;
    }
    let size = i128::from(req.size);
    let wanted = if req.rep {
        req.rcx & mask(req.addr_width)
    } else {
        1
    };
    let take = wanted.min(MAX_STRING_ELEMENTS);
    let off0 = i128::from((if req.write { req.rsi } else { req.rdi }) & mask(req.addr_width));
    let step = if req.df { -size } else { size };
    let mut status = StringIoStatus::Complete;
    let mut done = 0u64;
    while done < take {
        let off = off0 + step * i128::from(done);
        let in_width = off >= 0 && off + size - 1 <= m as i128;
        let addr = i128::from(req.seg_base) + off;
        if !in_width || addr + size - 1 > i128::from(u64::MAX) {
            status = StringIoStatus::OffsetWrap;
            break;
        }
        let addr = addr as u64;
        let mut buf = [0u8; 4];
        let n = usize::from(req.size);
        if req.write {
            if mem.read(addr, &mut buf[..n]).is_err() {
                status = StringIoStatus::MemoryFault {
                    addr,
                    device_read_lost: false,
                };
                break;
            }
            dev.port_out(req.port, req.size, u32::from_le_bytes(buf));
        } else {
            let v = dev.port_in(req.port, req.size).to_le_bytes();
            if mem.write(addr, &v[..n]).is_err() {
                status = StringIoStatus::MemoryFault {
                    addr,
                    device_read_lost: true,
                };
                break;
            }
        }
        done += 1;
    }
    if status == StringIoStatus::Complete && take < wanted {
        status = StringIoStatus::CapReached;
    }
    // The index register after `done` elements, modulo the address width.
    let after = (off0 + step * i128::from(done)).rem_euclid(m as i128 + 1) as u64;
    let mut e = Expect {
        rcx: req.rcx,
        rsi: req.rsi,
        rdi: req.rdi,
        done,
        status,
    };
    if req.write {
        e.rsi = merge(req.addr_width, req.rsi, after);
    } else {
        e.rdi = merge(req.addr_width, req.rdi, after);
    }
    if req.rep {
        e.rcx = merge(req.addr_width, req.rcx, wanted - done);
    }
    e
}

fn random_reg(rng: &mut Rng, w: AddrWidth, near: u64) -> u64 {
    let m = mask(w);
    match rng.below(8) {
        0 => rng.next(),
        1 => m.wrapping_sub(rng.below(8)),
        2 => rng.below(8),
        3 => near & m,
        4 => (near.wrapping_add(rng.below(64))) & m,
        5 => rng.next() | !m, // dirty upper bits
        _ => rng.below(0x2000),
    }
}

#[test]
fn string_io_equals_a_wide_arithmetic_reference() {
    let mut rng = Rng::new(0x5710_0001);
    let mut tally = [0u32; 6];
    let base: Vec<u8> = (0..0x4000usize)
        .map(|k| (k as u8).wrapping_mul(7) ^ 0x3c)
        .collect();
    for i in 0..20_000u32 {
        let addr_width = rng.pick(&[AddrWidth::Bits16, AddrWidth::Bits32, AddrWidth::Bits64]);
        // A window of 16 KiB; its position is the thing the guest registers aim at.
        let lo = match rng.below(5) {
            0 => u64::MAX - 0x6000 - rng.below(8),
            1 => 0,
            2 => 0x1_0000 - rng.below(0x2000),
            _ => rng.below(1 << 20),
        };
        let window_bytes = base.clone();
        let seg_base = match rng.below(6) {
            0 => lo,
            1 => lo.wrapping_sub(rng.below(0x4000)),
            2 => u64::MAX - rng.below(16),
            3 => rng.next(),
            _ => lo.saturating_sub(rng.below(0x1000)),
        };
        let near = lo.wrapping_sub(seg_base);
        let rand_port = rng.next() as u16;
        let req = StringIoRequest {
            port: rng.pick(&[0x1f0u16, 0x3f8, 0x60, 0x3f6, rand_port]),
            write: rng.below(2) == 0,
            size: rng.pick(&[1u8, 2, 4, 4, 2, 1, 0, 3, 8]),
            rep: rng.below(4) != 0,
            df: rng.below(3) == 0,
            addr_width,
            rcx: match rng.below(10) {
                0 => rng.next(),
                1 if rng.below(4) == 0 => MAX_STRING_ELEMENTS + rng.below(3) - 1,
                1..=2 => 0,
                _ => rng.below(48),
            },
            rsi: random_reg(&mut rng, addr_width, near),
            rdi: random_reg(&mut rng, addr_width, near),
            seg_base,
        };
        let mut m1 = Window {
            lo,
            bytes: window_bytes.clone(),
            writes: Vec::new(),
        };
        let mut m2 = Window {
            lo,
            bytes: window_bytes,
            writes: Vec::new(),
        };
        let seed_in = rng.next() as u32;
        let mut d1 = Port {
            next_in: seed_in,
            ..Port::default()
        };
        let mut d2 = Port {
            next_in: seed_in,
            ..Port::default()
        };
        let got = run_string_io(&req, &mut m1, &mut d1);
        let want = reference(&req, &mut m2, &mut d2);
        assert_eq!(got.status, want.status, "iteration {i}: {req:?}");
        assert_eq!(
            (got.rcx, got.rsi, got.rdi, got.done),
            (want.rcx, want.rsi, want.rdi, want.done),
            "iteration {i}: {req:?}"
        );
        assert_eq!(
            m1.writes, m2.writes,
            "iteration {i}: the bytes that reached memory"
        );
        assert_eq!(m1.bytes, m2.bytes, "iteration {i}");
        assert_eq!(
            d1.outs, d2.outs,
            "iteration {i}: the values that reached the port"
        );
        assert_eq!(d1.ins, d2.ins, "iteration {i}: the port reads");
        assert!(got.done <= MAX_STRING_ELEMENTS);
        assert!(d1.outs.len() + d1.ins.len() <= usize::try_from(MAX_STRING_ELEMENTS).unwrap() + 1);
        tally[match got.status {
            StringIoStatus::Complete => 0,
            StringIoStatus::CapReached => 1,
            StringIoStatus::OffsetWrap => 2,
            StringIoStatus::MemoryFault { .. } => 3,
            StringIoStatus::BadSize => 4,
        }] += 1;
        tally[5] += u32::from(got.done > 0);
    }
    for (k, name) in ["complete", "cap", "wrap", "fault", "bad size", "moved data"]
        .iter()
        .enumerate()
    {
        assert!(
            tally[k] > 100,
            "only {} `{name}` cases: {tally:?}",
            tally[k]
        );
    }
}
