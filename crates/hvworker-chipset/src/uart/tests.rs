use super::*;

const RBR: u16 = 0x3f8;
const IER: u16 = 0x3f9;
const IIR: u16 = 0x3fa;
const FCR: u16 = 0x3fa;
const LCR: u16 = 0x3fb;
const MCR: u16 = 0x3fc;
const LSR: u16 = 0x3fd;
const MSR: u16 = 0x3fe;
const SCR: u16 = 0x3ff;

fn up() -> Uart16550Rx {
    let mut u = Uart16550Rx::new();
    u.io_write(MCR, MCR_OUT2);
    u
}

#[test]
fn reset_state_reports_the_transmitter_empty_and_no_data() {
    let mut u = Uart16550Rx::new();
    assert_eq!(u.io_read(LSR), Some(0x60));
    assert_eq!(u.io_read(IIR), Some(0x01));
    assert!(!u.irq_level());
}

#[test]
fn a_received_byte_sets_data_ready_and_is_read_once() {
    let mut u = up();
    assert!(u.push_input(b'x'));
    assert_eq!(u.io_read(LSR).unwrap() & LSR_DR, LSR_DR);
    assert_eq!(u.io_read(RBR), Some(b'x'));
    assert_eq!(u.io_read(LSR).unwrap() & LSR_DR, 0);
    assert_eq!(u.io_read(RBR), Some(0), "an empty receiver reads zero");
}

#[test]
fn with_the_fifo_off_the_receiver_holds_one_byte_and_the_queue_the_rest() {
    let mut u = up();
    u.push_input_slice(b"abc");
    assert_eq!(u.receiver_len(), 1);
    assert_eq!(u.queued_input(), 2);
    let got: Vec<u8> = (0..3).map(|_| u.io_read(RBR).unwrap()).collect();
    assert_eq!(got, b"abc");
}

#[test]
fn the_receive_interrupt_follows_ier_and_out2_and_clears_when_read() {
    let mut u = up();
    u.push_input(1);
    assert!(!u.irq_level(), "IER is zero");
    u.io_write(IER, IER_RX);
    assert!(u.irq_level());
    assert_eq!(u.io_read(IIR), Some(0x04));
    u.io_write(MCR, 0);
    assert!(!u.irq_level(), "OUT2 gates the line");
    u.io_write(MCR, MCR_OUT2);
    u.io_read(RBR);
    assert!(!u.irq_level());
    assert_eq!(u.io_read(IIR), Some(0x01));
}

#[test]
fn the_transmitter_empty_interrupt_is_raised_by_enable_and_by_each_write_and_cleared_by_iir() {
    let mut u = up();
    u.io_write(IER, IER_THRE);
    assert_eq!(u.io_read(IIR), Some(0x02));
    assert_eq!(u.io_read(IIR), Some(0x01), "reading IIR cleared it");
    u.io_write(RBR, b'a');
    assert!(u.irq_level());
    assert_eq!(u.take_output(), b"a");
    assert_eq!(u.tx_total(), 1);
}

#[test]
fn priority_is_line_status_then_data_then_transmitter() {
    let mut u = up();
    u.io_write(IER, 0x07);
    u.io_write(RBR, b'a');
    u.push_input(1);
    for _ in 0..Uart16550Rx::INPUT_CAP + 5 {
        u.push_input(0);
    }
    assert_eq!(u.io_read(IIR), Some(0x06));
    assert_eq!(u.io_read(LSR).unwrap() & LSR_OE, LSR_OE);
    assert_eq!(
        u.io_read(LSR).unwrap() & LSR_OE,
        0,
        "reading LSR clears overrun"
    );
    assert_eq!(u.io_read(IIR), Some(0x04));
    while u.io_read(LSR).unwrap() & LSR_DR != 0 {
        u.io_read(RBR);
    }
    assert_eq!(u.io_read(IIR), Some(0x02));
}

#[test]
fn the_fifo_trigger_level_and_the_timeout_interrupt() {
    let mut u = up();
    u.io_write(IER, IER_RX);
    u.io_write(FCR, 0x01 | 0x40); // enable, trigger 4
    assert_eq!(u.io_read(IIR).unwrap() & 0xc0, 0xc0);
    u.push_input_slice(&[1, 2]);
    assert_eq!(u.io_read(IIR), Some(0xcc), "below the trigger: timeout");
    u.push_input_slice(&[3, 4, 5]);
    assert_eq!(u.io_read(IIR), Some(0xc4));
    assert_eq!(u.receiver_len(), 5);
    u.io_write(FCR, 0x01 | 0x02);
    assert_eq!(u.receiver_len(), 0, "FCR bit 1 clears the receive FIFO");
}

#[test]
fn the_fifo_is_sixteen_deep_and_the_queue_refills_it() {
    let mut u = up();
    u.io_write(FCR, 0x01);
    let data: Vec<u8> = (0..40).collect();
    u.push_input_slice(&data);
    assert_eq!(u.receiver_len(), Uart16550Rx::FIFO_DEPTH);
    assert_eq!(u.queued_input(), 24);
    let got: Vec<u8> = (0..40).map(|_| u.io_read(RBR).unwrap()).collect();
    assert_eq!(got, data);
}

#[test]
fn a_flood_is_bounded_dropped_and_counted_and_the_oldest_bytes_survive() {
    let mut u = up();
    let n = Uart16550Rx::INPUT_CAP + Uart16550Rx::FIFO_DEPTH + 10_000;
    let mut taken = 0;
    for i in 0..n {
        if u.push_input(i as u8) {
            taken += 1;
        }
    }
    assert!(u.queued_input() <= Uart16550Rx::INPUT_CAP);
    assert_eq!(
        taken,
        Uart16550Rx::INPUT_CAP + 1,
        "queue plus the one-byte receiver"
    );
    assert_eq!(u.input_dropped(), (n - taken) as u64);
    assert_eq!(u.overruns(), u.input_dropped());
    assert_eq!(u.io_read(RBR), Some(0), "the first byte is kept");
}

#[test]
fn the_output_buffer_is_bounded_and_counted() {
    let mut u = Uart16550Rx::new();
    for _ in 0..Uart16550Rx::TX_CAP + 7 {
        u.io_write(RBR, b'z');
    }
    assert_eq!(u.take_output().len(), Uart16550Rx::TX_CAP);
    assert_eq!(u.tx_dropped(), 7);
    assert_eq!(u.tx_total(), (Uart16550Rx::TX_CAP + 7) as u64);
}

#[test]
fn the_divisor_latch_shares_offsets_zero_and_one_with_data_and_ier() {
    let mut u = Uart16550Rx::new();
    u.io_write(IER, 0x0f);
    u.io_write(LCR, 0x83);
    u.io_write(RBR, 0x0c);
    u.io_write(IER, 0x01);
    assert_eq!(u.io_read(RBR), Some(0x0c));
    assert_eq!(u.io_read(IER), Some(0x01));
    u.io_write(LCR, 0x03);
    assert_eq!(u.io_read(IER), Some(0x0f), "IER kept");
    assert_eq!(u.tx_total(), 0, "a divisor byte is not transmitted");
}

#[test]
fn loopback_returns_the_byte_and_wires_the_modem_lines() {
    let mut u = Uart16550Rx::new();
    u.io_write(MCR, MCR_LOOP | 0x03);
    u.io_write(RBR, 0x5a);
    assert_eq!(u.io_read(RBR), Some(0x5a));
    assert_eq!(u.tx_total(), 0);
    assert_eq!(u.io_read(MSR), Some(0x30));
    u.io_write(IER, IER_RX);
    u.io_write(RBR, 1);
    assert!(!u.irq_level(), "no interrupt line in loopback");
    u.io_write(SCR, 0xa5);
    assert_eq!(u.io_read(SCR), Some(0xa5));
}

#[test]
fn irq4_reaches_the_pic_as_vector_0x24() {
    let mut pic = Pic8259::new();
    for (c, d, v) in [(0x20, 0x21, 0x20), (0xa0, 0xa1, 0x28)] {
        pic.io_write(c, 0x11);
        pic.io_write(d, v);
        pic.io_write(d, if c == 0x20 { 4 } else { 2 });
        pic.io_write(d, 1);
        pic.io_write(d, 0);
    }
    let mut u = up();
    u.io_write(IER, IER_RX);
    u.sync_irq(&mut pic);
    assert!(!pic.intr_pending());
    u.push_input(b'k');
    u.sync_irq(&mut pic);
    assert_eq!(pic.acknowledge(), Some(0x24));
    pic.io_write(0x20, 0x20);
    assert_eq!(pic.acknowledge(), None, "edge, already taken");
    u.io_read(RBR);
    u.sync_irq(&mut pic);
    u.push_input(b'j');
    u.sync_irq(&mut pic);
    assert_eq!(
        pic.acknowledge(),
        Some(0x24),
        "a new edge after the line dropped"
    );
}

#[test]
fn foreign_ports_are_counted() {
    let mut u = Uart16550Rx::new();
    assert!(!u.io_write(0x400, 1));
    assert_eq!(u.io_read(0x3f7), None);
    assert_eq!(u.bad_accesses(), 2);
    assert!(
        Uart16550Rx::claims(0x3f8) && Uart16550Rx::claims(0x3ff) && !Uart16550Rx::claims(0x2f8)
    );
}
