//! A seeded pseudo-random fuzz in the style of `hypervkit-virtio/tests/fuzz_all.rs`: fixed seeds, bounded
//! iteration counts, no third-party dependencies. It writes thousands of random register values, fills guest
//! memory with random descriptors and offers random frames, and checks that nothing panics, that the work of
//! one call is bounded, that the counters only grow and that no transmitted frame exceeds the cap.
#![allow(
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::assert_is_empty,
    clippy::decimal_bitwise_operands,
    clippy::identity_op
)]

mod e1000_common;

use e1000_common::*;
use hypervkit_nic_legacy::e1000::{self as e, E1000};
use hypervkit_nic_legacy::{GuestMemory, VecMemory};

/// Every counter value, in declaration order, read from the derived `Debug` output.
fn counter_values(d: &E1000) -> Vec<u64> {
    format!("{:?}", d.counters())
        .split(": ")
        .skip(1)
        .map(|s| {
            s.split(|c: char| !c.is_ascii_digit())
                .next()
                .unwrap()
                .parse()
                .unwrap()
        })
        .collect()
}

const REGS: [u32; 36] = [
    e::CTRL,
    e::STATUS,
    e::EECD,
    e::EERD,
    e::CTRL_EXT,
    e::MDIC,
    e::ICR,
    e::ITR,
    e::ICS,
    e::IMS,
    e::IMC,
    e::RCTL,
    e::TCTL,
    e::TIPG,
    e::RDBAL,
    e::RDBAH,
    e::RDLEN,
    e::RDH,
    e::RDT,
    e::RDTR,
    e::RADV,
    e::TDBAL,
    e::TDBAH,
    e::TDLEN,
    e::TDH,
    e::TDT,
    e::TIDV,
    e::TADV,
    e::RXCSUM,
    e::MTA,
    e::RAL0,
    e::RAL0 + 4,
    e::VFTA,
    e::STAT_BASE + 0x40,
    0x28,
    0x2828,
];

/// A memory that backs only part of the address space and counts its work.
struct Probe {
    inner: VecMemory,
    ops: u64,
}

impl GuestMemory for Probe {
    fn read(&self, gpa: u64, buf: &mut [u8]) -> bool {
        self.inner.read(gpa, buf)
    }
    fn write(&mut self, gpa: u64, buf: &[u8]) -> bool {
        self.ops += 1;
        self.inner.write(gpa, buf)
    }
}

fn run(seed: u64, steps: usize) {
    let mut rng = Rng::new(seed);
    let mut dev = E1000::new(MAC);
    let mut mem = Probe {
        inner: VecMemory::new(0x4_0000),
        ops: 0,
    };
    mem.inner
        .as_mut_slice()
        .copy_from_slice(&rng.bytes(0x4_0000));
    let mut last = counter_values(&dev);
    let mut tx_frames_seen = 0u64;
    for step in 0..steps {
        let before_desc = dev.counters().tx_descriptors;
        let before_ops = mem.ops;
        match rng.below(10) {
            0..=4 => {
                // a register write: mostly in-range values, sometimes wild
                let reg = REGS[rng.below(REGS.len() as u64) as usize]
                    + 4 * (rng.below(4) as u32) * u32::from(rng.below(8) == 0);
                let v = match rng.below(6) {
                    0 => rng.next() as u32,
                    1 => (rng.below(0x40) as u32) << 4,
                    2 => 0x2_0000 + rng.below(0x2_0000) as u32,
                    3 => 0x1000 * (1 + rng.below(0x30) as u32),
                    4 => 0xffff_ffff,
                    _ => rng.below(300) as u32,
                };
                let v = if reg == e::CTRL {
                    v & !e::CTRL_RST | u32::from(rng.below(50) == 0) << 26
                } else {
                    v
                };
                let size = [1usize, 2, 4, 4, 4, 3, 8][rng.below(7) as usize];
                let off = u64::from(reg) + rng.below(4) * u64::from(rng.below(5) == 0);
                dev.mmio_write(&mut mem, off, size, v);
                if reg == e::TDT || reg == e::TCTL {
                    assert!(
                        dev.counters().tx_descriptors - before_desc
                            <= e::MAX_TX_DESCRIPTORS_PER_KICK as u64,
                        "step {step}: unbounded transmit work"
                    );
                }
            }
            5 => {
                let reg = REGS[rng.below(REGS.len() as u64) as usize];
                let _ = dev.mmio_read(
                    u64::from(reg) + rng.below(6),
                    [1, 2, 4, 8][rng.below(4) as usize],
                );
            }
            6 => {
                // the I/O window
                dev.io_write(
                    &mut mem,
                    rng.below(10),
                    [1, 2, 4][rng.below(3) as usize],
                    rng.next() as u32,
                );
                let _ = dev.io_read(rng.below(10), [1, 2, 4][rng.below(3) as usize]);
            }
            7 => dev.poll_tx(&mut mem),
            _ => {
                // a frame, sometimes to our address, sometimes broadcast, sometimes wild
                let len = match rng.below(5) {
                    0 => rng.below(14) as usize,
                    1 => 14 + rng.below(1600) as usize,
                    2 => rng.below(20_000) as usize,
                    _ => 60 + rng.below(100) as usize,
                };
                let mut f = rng.bytes(len);
                if f.len() >= 6 {
                    match rng.below(3) {
                        0 => f[..6].copy_from_slice(&MAC),
                        1 => f[..6].copy_from_slice(&[0xff; 6]),
                        _ => {}
                    }
                }
                let _ = dev.receive(&mut mem, &f);
            }
        }
        // the transmit queue drains sometimes; frames never exceed the cap
        while let Some(f) = dev.take_tx() {
            assert!(
                f.len() <= e::MAX_TX_FRAME,
                "step {step}: frame of {}",
                f.len()
            );
            assert!(!f.is_empty());
            tx_frames_seen += 1;
        }
        assert!(dev.tx_pending() <= e::MAX_TX_QUEUE);
        assert!(
            mem.ops - before_ops <= 4 * e::MAX_TX_DESCRIPTORS_PER_KICK as u64 + 8,
            "step {step}: {} memory writes in one call",
            mem.ops - before_ops
        );
        let now = counter_values(&dev);
        for (i, (a, b)) in last.iter().zip(&now).enumerate() {
            assert!(b >= a, "step {step}: counter {i} went down");
        }
        last = now;
        let _ = dev.irq_asserted();
    }
    assert_eq!(
        dev.counters().tx_frames,
        tx_frames_seen,
        "every counted frame was taken"
    );
}

#[test]
fn fuzz_random_register_traffic() {
    for seed in [1u64, 7, 0xdead_beef, 0x1234_5678_9abc_def0] {
        run(seed, 6000);
    }
}

#[test]
fn fuzz_with_a_working_driver_in_the_middle() {
    // random traffic over a card that is up and has live rings: the random descriptors are what is hostile
    let mut rng = Rng::new(99);
    let mut r = Rig::new();
    r.driver_up();
    let mut taken = 0u64;
    for round in 0..400 {
        // random descriptor contents in both rings
        let junk = rng.bytes(RING_DESCS as usize * 16);
        r.mem.as_mut_slice()[TX_RING as usize..TX_RING as usize + junk.len()]
            .copy_from_slice(&junk);
        let junk = rng.bytes(RING_DESCS as usize * 16);
        r.mem.as_mut_slice()[RX_RING as usize..RX_RING as usize + junk.len()]
            .copy_from_slice(&junk);
        r.wr(e::TDT, rng.below(u64::from(RING_DESCS)) as u32);
        r.wr(e::RDT, rng.below(u64::from(RING_DESCS)) as u32);
        for _ in 0..4 {
            let f = frame_to(
                if rng.below(2) == 0 { MAC } else { [0xff; 6] },
                60 + rng.below(1400) as usize,
            );
            let _ = r.dev.receive(&mut r.mem, &f);
        }
        while let Some(f) = r.dev.take_tx() {
            assert!(f.len() <= e::MAX_TX_FRAME);
            taken += 1;
        }
        r.rd(e::ICR);
        let _ = round;
    }
    assert_eq!(r.dev.counters().tx_frames, taken);
}
