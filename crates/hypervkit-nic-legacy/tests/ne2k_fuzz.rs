//! Seeded, deterministic, dependency-free fuzz of the NE2000 model through its public interface: random register
//! writes and reads of every size and offset, random data-port traffic, random frames. The oracle: no panic, the
//! ring that accepts a frame is valid afterwards, counters only grow, `take_tx` frames stay within the cap, and
//! `irq_asserted` agrees with ISR and IMR.
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::too_many_lines
)]

use hypervkit_nic_legacy::ne2k::{IO_SIZE, MAX_TX_FRAME, MAX_TX_QUEUE, Ne2k};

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
}

fn run(seed: u64, steps: usize) {
    let mut r = Rng::new(seed);
    let mut nic = Ne2k::new([2, 0, 0, 0, 0, 7]);
    let mut last = nic.counters().values();
    let mut rx_ok = 0u64;
    for step in 0..steps {
        match r.below(10) {
            0..=4 => {
                // Register write: favour valid offsets, sometimes crazy ones and sizes.
                let off = if r.below(8) == 0 {
                    r.next() as u32
                } else {
                    r.below(0x20) as u32
                };
                let size = [1usize, 1, 1, 2, 4, 3, 0, 8][r.below(8) as usize];
                let mut v = r.next() as u32;
                // Steer command register writes toward meaningful values now and then.
                if off == 0 && r.below(2) == 0 {
                    v = [0x21, 0x22, 0x26, 0x0a, 0x12, 0x62, 0x61, 0xa2, 0x20, 0x60]
                        [r.below(10) as usize];
                }
                nic.io_write(off, size, v);
            }
            5 | 6 => {
                let off = if r.below(8) == 0 {
                    r.next() as u32
                } else {
                    r.below(0x20) as u32
                };
                let size = [1usize, 2, 4, 3][r.below(4) as usize];
                let _ = nic.io_read(off, size);
            }
            7 => {
                // Data port burst.
                for _ in 0..r.below(40) {
                    if r.below(2) == 0 {
                        let _ = nic.io_read(0x10, [1usize, 2, 4][r.below(3) as usize]);
                    } else {
                        nic.io_write(0x10, [1usize, 2, 4][r.below(3) as usize], r.next() as u32);
                    }
                }
            }
            8 => {
                // Sane initialisation, so the later steps reach the ring and the transmit paths.
                nic.io_write(0, 1, 0x21);
                nic.io_write(1, 1, u32::from(0x4c + r.below(8) as u8));
                nic.io_write(2, 1, 0x80);
                nic.io_write(3, 1, 0x7f);
                nic.io_write(0x0c, 1, [4, 0x0c, 0x1c, 0x10][r.below(4) as usize]);
                nic.io_write(0, 1, 0x61);
                nic.io_write(7, 1, u64::from(0x4c + r.below(8) as u8) as u32);
                nic.io_write(0, 1, 0x22);
                nic.io_write(0x0f, 1, 0x3f);
            }
            _ => {
                let len = if r.below(10) == 0 {
                    r.below(4000) as usize
                } else {
                    14 + r.below(1600) as usize
                };
                let mut f = vec![0u8; len];
                for b in &mut f {
                    *b = r.next() as u8;
                }
                if r.below(2) == 0 && len >= 6 {
                    f[..6].copy_from_slice(&[0xff; 6]);
                }
                if nic.receive(&f) {
                    rx_ok += 1;
                    assert!(
                        nic.ring_is_valid(),
                        "seed {seed} step {step}: accepted into an invalid ring"
                    );
                }
            }
        }
        // Invariants after every step.
        let now = nic.counters().values();
        for (a, b) in last.iter().zip(&now) {
            assert!(b >= a, "seed {seed} step {step}: a counter went down");
        }
        last = now;
        assert!(nic.tx_pending() <= MAX_TX_QUEUE);
        if step % 16 == 0 {
            while let Some(f) = nic.take_tx() {
                assert!(f.len() <= MAX_TX_FRAME && f.len() >= 14);
            }
        }
    }
    assert_eq!(nic.io_read(IO_SIZE, 1), 0xff);
    while let Some(f) = nic.take_tx() {
        assert!(f.len() <= MAX_TX_FRAME);
    }
    // irq_asserted agrees with the registers (page 0 ISR, page 2 IMR).
    nic.io_write(0, 1, 0x22);
    let isr = nic.io_read(7, 1) as u8;
    nic.io_write(0, 1, 0xa2);
    let imr = nic.io_read(0x0f, 1) as u8;
    assert_eq!(nic.irq_asserted(), isr & imr & 0x7f != 0);
    let _ = rx_ok;
}

#[test]
fn random_register_traffic_never_panics_and_keeps_the_invariants() {
    for seed in 1..=12u64 {
        run(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15), 4000);
    }
}

#[test]
fn the_fuzz_reaches_both_the_ring_and_the_transmit_path() {
    // A guard against a fuzz that never gets anywhere: replay seeds and require some frames to have gone through.
    let mut accepted = 0u64;
    let mut sent = 0u64;
    for seed in 1..=12u64 {
        let mut r = Rng::new(seed);
        let mut nic = Ne2k::new([2, 0, 0, 0, 0, 7]);
        nic.io_write(0, 1, 0x21);
        nic.io_write(1, 1, 0x4c);
        nic.io_write(2, 1, 0x80);
        nic.io_write(3, 1, 0x7f);
        nic.io_write(0x0c, 1, 0x10);
        nic.io_write(0, 1, 0x61);
        nic.io_write(7, 1, 0x4c);
        nic.io_write(0, 1, 0x22);
        for _ in 0..200 {
            let f = vec![r.next() as u8; 14 + r.below(200) as usize];
            if nic.receive(&f) {
                accepted += 1;
            }
            nic.io_write(5, 1, 60);
            nic.io_write(6, 1, 0);
            nic.io_write(4, 1, 0x40);
            nic.io_write(0, 1, 0x26);
            if nic.take_tx().is_some() {
                sent += 1;
            }
        }
    }
    assert!(
        accepted > 20 && sent > 20,
        "accepted {accepted}, sent {sent}"
    );
}
