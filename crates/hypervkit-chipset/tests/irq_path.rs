//! The interrupt path of R5/R5b in the pure models: PIT channel 0 and the 16550 receive path into the 8259 pair, and a
//! deterministic fuzz over arbitrary port accesses to all three. Nothing is delivered to a vCPU; the test plays the
//! host: poll the timer, sync the UART line, acknowledge the PIC, send EOI.
#![allow(clippy::cast_possible_truncation, clippy::missing_panics_doc)]

use std::sync::Arc;

use hypervkit_chipset::pic::{MASTER_CMD, MASTER_DATA, Pic8259, SLAVE_CMD, SLAVE_DATA};
use hypervkit_chipset::pit::{self, Pit8254};
use hypervkit_chipset::uart::Uart16550Rx;
use hypervkit_chipset::{Clock, ManualClock};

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
        self.next() % n.max(1)
    }
}

fn linux_init(p: &mut Pic8259) {
    p.io_write(MASTER_CMD, 0x11);
    p.io_write(MASTER_DATA, 0x20);
    p.io_write(MASTER_DATA, 0x04);
    p.io_write(MASTER_DATA, 0x01);
    p.io_write(SLAVE_CMD, 0x11);
    p.io_write(SLAVE_DATA, 0x28);
    p.io_write(SLAVE_DATA, 0x02);
    p.io_write(SLAVE_DATA, 0x01);
    p.io_write(MASTER_DATA, 0x00);
    p.io_write(SLAVE_DATA, 0x00);
}

#[test]
fn a_tick_and_a_received_byte_reach_the_guest_as_vectors_0x20_and_0x24_in_priority_order() {
    let clock = Arc::new(ManualClock::new());
    let mut pit = Pit8254::new(clock.clone());
    let mut uart = Uart16550Rx::new();
    let mut pic = Pic8259::new();
    linux_init(&mut pic);
    pit.io_write(pit::CONTROL, 0x34);
    pit.io_write(pit::CHANNEL0_DATA, 0xa9); // 1193 ticks, about 1 ms
    pit.io_write(pit::CHANNEL0_DATA, 0x04);
    uart.io_write(0x3f9, 0x01);
    uart.io_write(0x3fc, 0x08);

    uart.push_input(b'?');
    clock.advance_ns(1_500_000);
    pit.poll_into(&mut pic);
    uart.sync_irq(&mut pic);
    assert_eq!(pic.acknowledge(), Some(0x20));
    assert_eq!(pic.acknowledge(), None, "blocked behind IRQ 0 in service");
    pic.io_write(MASTER_CMD, 0x20);
    assert_eq!(pic.acknowledge(), Some(0x24));
    pic.io_write(MASTER_CMD, 0x20);
    assert_eq!(uart.io_read(0x3f8), Some(b'?'));
    uart.sync_irq(&mut pic);
    assert!(!pic.intr_pending());
}

#[test]
fn a_stuck_uart_line_is_one_interrupt_until_the_guest_reads_the_byte() {
    let mut uart = Uart16550Rx::new();
    let mut pic = Pic8259::new();
    linux_init(&mut pic);
    uart.io_write(0x3f9, 0x01);
    uart.io_write(0x3fc, 0x08);
    uart.push_input(1);
    for _ in 0..100 {
        uart.sync_irq(&mut pic);
    }
    assert_eq!(pic.acknowledge(), Some(0x24));
    pic.io_write(MASTER_CMD, 0x20);
    for _ in 0..100 {
        uart.sync_irq(&mut pic);
    }
    assert_eq!(
        pic.acknowledge(),
        None,
        "an edge PIC does not repeat a held line"
    );
}

#[test]
fn fuzz_port_accesses_never_panic_and_stay_bounded() {
    for seed in 1..=8u64 {
        let mut rng = Rng::new(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let clock = Arc::new(ManualClock::new());
        let mut pit = Pit8254::new(clock.clone());
        let mut uart = Uart16550Rx::new();
        let mut pic = Pic8259::new();
        let ports: [u16; 20] = [
            0x20, 0x21, 0xa0, 0xa1, 0x4d0, 0x4d1, 0x40, 0x42, 0x43, 0x3f8, 0x3f9, 0x3fa, 0x3fb,
            0x3fc, 0x3fd, 0x3fe, 0x3ff, 0x3f7, 0x400, 0x61,
        ];
        let mut vectors = 0u32;
        for step in 0..20_000u32 {
            let port = ports[rng.below(ports.len() as u64) as usize];
            let value = rng.next() as u8;
            match rng.below(9) {
                0..=2 => {
                    pic.io_write(port, value);
                    pit.io_write(port, value);
                    uart.io_write(port, value);
                }
                3 => {
                    let _ = (pic.io_read(port), pit.io_read(port), uart.io_read(port));
                }
                4 => clock.advance_ns(rng.below(50_000_000)),
                5 => {
                    pit.poll_into(&mut pic);
                }
                6 => {
                    uart.push_input_slice(&[value; 64]);
                    uart.sync_irq(&mut pic);
                }
                7 => {
                    if let Some(v) = pic.acknowledge() {
                        vectors += 1;
                        // A served vector is the base of one of the two chips plus a line.
                        assert!(
                            v.wrapping_sub(pic.vector_base(0)) < 8
                                || v.wrapping_sub(pic.vector_base(1)) < 8
                        );
                    }
                }
                _ => {
                    pic.io_write(MASTER_CMD, 0x20);
                    pic.io_write(SLAVE_CMD, 0x20);
                }
            }
            assert!(
                uart.queued_input() <= Uart16550Rx::INPUT_CAP,
                "seed {seed} step {step}"
            );
            assert!(uart.receiver_len() <= Uart16550Rx::FIFO_DEPTH);
            assert!(uart.take_output().len() <= Uart16550Rx::TX_CAP);
            assert!(pic.in_service(0).count_ones() <= 8);
        }
        assert!(clock.now_ns() > 0 && vectors < 20_000, "seed {seed}");
        let _ = pit.next_deadline_ns();
    }
}
