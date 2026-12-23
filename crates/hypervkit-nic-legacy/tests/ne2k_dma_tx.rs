//! Remote DMA through the data port and the transmit path.
#![allow(clippy::cast_possible_truncation)]
mod ne2k_common;
use ne2k_common::{Driver, frame};

fn started() -> Driver {
    let mut d = Driver::new();
    d.probe();
    d.ei_init(true, 0x04, [0; 8]);
    d
}

#[test]
fn a_remote_write_reads_back_in_dwords() {
    let mut d = started();
    let data: Vec<u8> = (0..64u8).map(|i| i.wrapping_mul(3)).collect();
    assert!(d.block_output(0x4100, &data));
    d.out(7, 0x40);
    assert_eq!(d.block_input(0x4100, 64), data);
    assert_eq!(d.nic.counters().rdma_excess_bytes, 0);
}

#[test]
fn a_count_that_is_not_a_multiple_of_four_uses_the_tail_accesses() {
    let mut d = started();
    for n in [1usize, 2, 3, 5, 6, 7, 61] {
        let data: Vec<u8> = (0..n as u8).map(|i| i ^ 0xa5).collect();
        assert!(d.block_output(0x4200, &data), "n={n}");
        d.out(7, 0x40);
        assert_eq!(d.block_input(0x4200, n), data, "n={n}");
    }
}

#[test]
fn rounding_the_count_up_to_four_moves_the_extra_bytes_not_past_the_count() {
    // The `flags & 0x4` path of 16.28 rounds the count up: a dword read of a 5-byte transfer asks for 8 bytes.
    let mut d = started();
    d.out(0, 0x22);
    d.out(0x0a, 5);
    d.out(0x0b, 0);
    d.out(8, 0);
    d.out(9, 0x41);
    d.out(0, 0x0a);
    let _ = d.nic.io_read(0x10, 4);
    let _ = d.nic.io_read(0x10, 4);
    assert_eq!(d.nic.counters().rdma_excess_bytes, 3);
    assert_eq!(d.inb(7) & 0x40, 0x40);
    // Nothing more to read.
    assert_eq!(d.nic.io_read(0x10, 4), 0);
    assert_eq!(d.nic.counters().data_port_idle_reads, 1);
}

#[test]
fn a_transmit_hands_the_frame_to_the_host_and_interrupts() {
    let mut d = started();
    let f = frame([0xff; 6], 90);
    assert!(!d.nic.irq_asserted() || d.inb(7) != 0);
    d.out(7, 0xff);
    d.xmit(&f);
    assert_eq!(d.inb(7) & 0x02, 0x02, "PTX");
    assert!(d.nic.irq_asserted());
    assert_eq!(d.inb(4) & 1, 1, "TSR says transmitted");
    assert_eq!(d.nic.take_tx().as_deref(), Some(&f[..]));
    assert!(d.nic.take_tx().is_none());
    d.out(7, 0xff);
    assert!(!d.nic.irq_asserted());
    assert_eq!(d.nic.counters().tx_frames, 1);
}

#[test]
fn the_interrupt_mask_gates_the_line_and_reset_does_not_assert_it() {
    let mut d = started();
    d.out(0x0f, 0);
    d.xmit(&frame([0xff; 6], 60));
    assert_ne!(d.inb(7) & 2, 0);
    assert!(!d.nic.irq_asserted(), "masked");
    d.out(0x0f, 0x3f);
    assert!(d.nic.irq_asserted());
    d.out(7, 0xff);
    let _ = d.inb(0x1f);
    d.out(0x0f, 0x7f);
    assert!(!d.nic.irq_asserted(), "ISR holds only the reset bit");
}

#[test]
fn transmit_in_loopback_completes_without_reaching_the_host() {
    let mut d = started();
    d.out(0x0d, 2);
    d.xmit(&frame([0xff; 6], 60));
    assert_ne!(d.inb(7) & 2, 0);
    assert!(d.nic.take_tx().is_none());
    assert_eq!(d.nic.counters().tx_loopback, 1);
}

#[test]
fn a_full_transmit_queue_drops_and_counts() {
    use hypervkit_nic_legacy::ne2k::MAX_TX_QUEUE;
    let mut d = started();
    for _ in 0..MAX_TX_QUEUE + 3 {
        d.xmit(&frame([0xff; 6], 60));
    }
    assert_eq!(d.nic.tx_pending(), MAX_TX_QUEUE);
    assert_eq!(d.nic.counters().tx_queue_full, 3);
}

#[test]
fn a_command_of_stop_blocks_transmit() {
    let mut d = started();
    assert!(d.block_output(0x4000, &[0u8; 64]));
    d.out(0, 0x21);
    d.out(5, 64);
    d.out(6, 0);
    d.out(4, 0x40);
    d.out(0, 0x25);
    assert!(d.nic.take_tx().is_none());
    assert_eq!(d.nic.counters().tx_while_stopped, 1);
}
