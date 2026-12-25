use super::*;

/// The sequence Linux and firmware use: master vectors 0x20, slave 0x28, cascade on 2, 8086 mode.
fn init(p: &mut Pic8259, master: u8, slave: u8) {
    p.io_write(MASTER_CMD, 0x11);
    p.io_write(MASTER_DATA, master);
    p.io_write(MASTER_DATA, 0x04);
    p.io_write(MASTER_DATA, 0x01);
    p.io_write(SLAVE_CMD, 0x11);
    p.io_write(SLAVE_DATA, slave);
    p.io_write(SLAVE_DATA, 0x02);
    p.io_write(SLAVE_DATA, 0x01);
    p.io_write(MASTER_DATA, 0x00);
    p.io_write(SLAVE_DATA, 0x00);
}

fn ready() -> Pic8259 {
    let mut p = Pic8259::new();
    init(&mut p, 0x20, 0x28);
    p
}

#[test]
fn uninitialised_pair_masks_everything_and_serves_nothing() {
    let mut p = Pic8259::new();
    assert_eq!(p.io_read(MASTER_DATA), Some(0xff));
    p.raise_irq(1);
    assert!(!p.intr_pending());
    assert_eq!(p.intr_vector(), None);
}

#[test]
fn icw_sequence_sets_bases_and_clears_masks() {
    let mut p = Pic8259::new();
    p.io_write(MASTER_DATA, 0xaa);
    assert_eq!(p.io_read(MASTER_DATA), Some(0xaa), "OCW1 before init");
    init(&mut p, 0x23, 0x2f);
    assert_eq!(p.vector_base(0), 0x20, "low three bits of ICW2 are ignored");
    assert_eq!(p.vector_base(1), 0x28);
    assert_eq!(p.mask(0), 0);
    assert_eq!(p.vector_base(2), 0);
}

#[test]
fn a_single_chip_init_without_icw4_skips_icw3_and_icw4() {
    let mut p = Pic8259::new();
    p.io_write(MASTER_CMD, 0x12); // ICW1: single, no ICW4
    p.io_write(MASTER_DATA, 0x40);
    p.io_write(MASTER_DATA, 0xfe); // this is OCW1
    assert_eq!(p.io_read(MASTER_DATA), Some(0xfe));
    p.raise_irq(1);
    assert!(!p.intr_pending(), "IRQ 1 is masked");
    p.lower_irq(1);
    p.io_write(MASTER_DATA, 0x00);
    p.raise_irq(1);
    assert_eq!(p.intr_vector(), Some(0x41));
}

#[test]
fn edge_interrupt_is_acknowledged_once_and_blocks_until_eoi() {
    let mut p = ready();
    p.raise_irq(1);
    assert!(p.intr_pending());
    assert_eq!(p.in_service(0), 0);
    assert_eq!(p.intr_vector(), Some(0x21));
    assert_eq!(p.in_service(0), 0b10);
    assert!(!p.intr_pending(), "the edge was consumed");
    p.lower_irq(1);
    p.raise_irq(1);
    assert!(!p.intr_pending(), "IRQ 1 is still in service");
    p.io_write(MASTER_CMD, 0x20);
    assert!(p.intr_pending(), "a second edge was latched meanwhile");
    assert_eq!(p.intr_vector(), Some(0x21));
}

#[test]
fn priority_is_fixed_with_irq_zero_highest() {
    let mut p = ready();
    p.raise_irq(5);
    p.raise_irq(3);
    p.raise_irq(6);
    assert_eq!(p.intr_vector(), Some(0x23));
    assert_eq!(p.intr_vector(), None, "IRQ 3 blocks the lower priorities");
    p.raise_irq(0);
    assert_eq!(p.intr_vector(), Some(0x20), "a higher priority nests");
    p.io_write(MASTER_CMD, 0x20); // EOI IRQ 0
    p.io_write(MASTER_CMD, 0x20); // EOI IRQ 3
    assert_eq!(p.intr_vector(), Some(0x25));
    p.io_write(MASTER_CMD, 0x20);
    assert_eq!(p.intr_vector(), Some(0x26));
}

#[test]
fn mask_register_holds_requests_back() {
    let mut p = ready();
    p.io_write(MASTER_DATA, 0b0000_1000);
    p.raise_irq(3);
    assert!(!p.intr_pending());
    assert_eq!(p.io_read(MASTER_CMD), Some(0b1000), "IRR shows it");
    p.io_write(MASTER_DATA, 0);
    assert_eq!(p.intr_vector(), Some(0x23));
}

#[test]
fn ocw3_selects_irr_or_isr_for_command_port_reads() {
    let mut p = ready();
    p.raise_irq(4);
    assert_eq!(p.io_read(MASTER_CMD), Some(0x10));
    p.io_write(MASTER_CMD, 0x0b); // read ISR
    assert_eq!(p.io_read(MASTER_CMD), Some(0));
    p.intr_vector();
    assert_eq!(p.io_read(MASTER_CMD), Some(0x10));
    p.io_write(MASTER_CMD, 0x0a); // back to IRR
    assert_eq!(p.io_read(MASTER_CMD), Some(0));
    p.io_write(MASTER_CMD, 0x08); // no read-register change
    assert_eq!(p.io_read(MASTER_CMD), Some(0));
}

#[test]
fn specific_eoi_clears_the_named_input_only() {
    let mut p = ready();
    p.raise_irq(5);
    p.intr_vector();
    p.raise_irq(1);
    p.intr_vector();
    assert_eq!(p.in_service(0), 0b10_0010);
    p.io_write(MASTER_CMD, 0x60 | 5);
    assert_eq!(p.in_service(0), 0b10);
    p.io_write(MASTER_CMD, 0x60 | 6);
    assert_eq!(
        p.in_service(0),
        0b10,
        "clearing a bit that is not set does nothing"
    );
    p.io_write(MASTER_CMD, 0x20);
    assert_eq!(p.in_service(0), 0);
}

#[test]
fn nonspecific_eoi_clears_the_highest_priority_in_service() {
    let mut p = ready();
    p.raise_irq(6);
    p.intr_vector();
    p.raise_irq(2 + 1);
    p.intr_vector();
    assert_eq!(p.in_service(0), 0b100_1000);
    p.io_write(MASTER_CMD, 0x20);
    assert_eq!(p.in_service(0), 0b100_0000);
}

#[test]
fn rotation_changes_the_priority_order() {
    let mut p = ready();
    p.raise_irq(3);
    p.intr_vector();
    p.lower_irq(3);
    p.io_write(MASTER_CMD, 0xa0); // rotate on non-specific EOI: IRQ 3 becomes the lowest
    assert_eq!(p.in_service(0), 0);
    p.raise_irq(3);
    p.raise_irq(4);
    assert_eq!(p.intr_vector(), Some(0x24), "IRQ 4 is now the highest");
    p.io_write(MASTER_CMD, 0xc0 | 7); // set priority: lowest = 7, so IRQ 0 is highest again
    p.io_write(MASTER_CMD, 0x60 | 4);
    assert_eq!(p.intr_vector(), Some(0x23));
}

#[test]
fn auto_eoi_never_sets_in_service() {
    let mut p = Pic8259::new();
    p.io_write(MASTER_CMD, 0x13);
    p.io_write(MASTER_DATA, 0x20);
    p.io_write(MASTER_DATA, 0x03); // 8086 mode, auto EOI (single chip)
    p.raise_irq(4);
    assert_eq!(p.intr_vector(), Some(0x24));
    assert_eq!(p.in_service(0), 0);
    p.lower_irq(4);
    p.raise_irq(6);
    assert_eq!(p.intr_vector(), Some(0x26));
}

#[test]
fn slave_interrupts_go_through_the_cascade() {
    let mut p = ready();
    p.raise_irq(12);
    assert!(p.intr_pending());
    assert_eq!(p.intr_vector(), Some(0x2c));
    assert_eq!(
        p.in_service(0),
        0b100,
        "cascade input in service on the master"
    );
    assert_eq!(p.in_service(1), 0b1_0000);
    assert!(!p.intr_pending());
    p.lower_irq(12);
    p.io_write(SLAVE_CMD, 0x20);
    p.io_write(MASTER_CMD, 0x20);
    assert_eq!(p.in_service(0) | p.in_service(1), 0);
    // A slave request does not get through while its mask bit is set.
    p.io_write(SLAVE_DATA, 0x01);
    p.raise_irq(8);
    assert!(!p.intr_pending());
    p.io_write(SLAVE_DATA, 0x00);
    assert_eq!(p.intr_vector(), Some(0x28));
}

#[test]
fn master_mask_of_the_cascade_input_hides_the_slave() {
    let mut p = ready();
    p.io_write(MASTER_DATA, 0b100);
    p.raise_irq(9);
    assert!(!p.intr_pending());
}

#[test]
fn a_slave_request_masked_before_the_acknowledge_drops_int() {
    let mut p = ready();
    p.raise_irq(11);
    assert!(p.intr_pending());
    p.io_write(SLAVE_DATA, 0xff); // mask it between INT and INTA
    // INT dropped, so no acknowledge cycle happens.
    assert_eq!(p.intr_vector(), None);
}

#[test]
fn level_inputs_follow_the_line_after_eoi() {
    let mut p = ready();
    p.io_write(ELCR_MASTER, 0x20); // IRQ 5 level
    p.raise_irq(5);
    assert_eq!(p.intr_vector(), Some(0x25));
    p.io_write(MASTER_CMD, 0x20);
    assert!(p.intr_pending(), "the line is still high");
    assert_eq!(p.intr_vector(), Some(0x25));
    p.lower_irq(5);
    p.io_write(MASTER_CMD, 0x20);
    assert!(!p.intr_pending());
    // A pulse that ends before the acknowledge is lost for a level input.
    p.raise_irq(5);
    p.lower_irq(5);
    assert!(!p.intr_pending());
}

#[test]
fn an_edge_pulse_is_remembered_after_the_line_drops() {
    let mut p = ready();
    p.raise_irq(7);
    p.lower_irq(7);
    assert!(p.intr_pending());
    assert_eq!(p.intr_vector(), Some(0x27));
}

#[test]
fn elcr_ports_keep_only_programmable_bits() {
    let mut p = Pic8259::new();
    p.io_write(ELCR_MASTER, 0xff);
    p.io_write(ELCR_SLAVE, 0xff);
    assert_eq!(p.io_read(ELCR_MASTER), Some(0xf8));
    assert_eq!(p.io_read(ELCR_SLAVE), Some(0xde));
}

#[test]
fn irq_two_and_out_of_range_lines_are_ignored() {
    let mut p = ready();
    p.raise_irq(2);
    p.raise_irq(16);
    p.raise_irq(255);
    assert!(!p.intr_pending());
    p.lower_irq(2);
    p.lower_irq(200);
}

#[test]
fn foreign_ports_are_not_claimed() {
    let mut p = Pic8259::new();
    assert!(!p.io_write(0x22, 1));
    assert_eq!(p.io_read(0x22), None);
    assert!(Pic8259::claims(0x4d0) && Pic8259::claims(0xa1) && !Pic8259::claims(0x60));
}

#[test]
fn reinitialisation_clears_pending_state() {
    let mut p = ready();
    p.raise_irq(1);
    p.intr_vector();
    assert_eq!(p.in_service(0), 0b10);
    init(&mut p, 0x30, 0x38);
    assert_eq!(p.in_service(0), 0);
    assert_eq!(p.vector_base(0), 0x30);
    assert!(!p.intr_pending());
}

// ---- the line to vector path and hostile sequences (R5) ---------------------------------------------------------

#[test]
fn irq0_and_irq4_map_to_base_plus_line_and_acknowledge_returns_them() {
    let mut p = ready();
    assert_eq!(p.vector_for_irq(0), Some(0x20));
    assert_eq!(p.vector_for_irq(4), Some(0x24));
    assert_eq!(p.vector_for_irq(8), Some(0x28));
    assert_eq!(
        p.vector_for_irq(2),
        None,
        "the cascade resolves to the slave line"
    );
    assert_eq!(p.vector_for_irq(16), None);
    p.raise_irq(4);
    p.raise_irq(0);
    assert_eq!(p.acknowledge(), Some(0x20), "IRQ 0 outranks IRQ 4");
    assert_eq!(
        p.acknowledge(),
        None,
        "IRQ 0 is in service and blocks IRQ 4"
    );
    p.io_write(MASTER_CMD, 0x20);
    assert_eq!(p.acknowledge(), Some(0x24));
    assert_eq!(p.in_service(0), 0x10);
}

#[test]
fn a_reprogrammed_base_moves_the_vectors_and_an_uninitialised_chip_has_none() {
    let mut p = Pic8259::new();
    assert_eq!(p.vector_for_irq(0), None);
    init(&mut p, 0x70, 0x78);
    assert_eq!(p.vector_for_irq(4), Some(0x74));
    p.io_write(MASTER_CMD, 0x11);
    assert_eq!(
        p.vector_for_irq(0),
        None,
        "mid-initialisation is not initialised"
    );
}

#[test]
fn eoi_with_nothing_in_service_changes_nothing() {
    let mut p = ready();
    p.raise_irq(4);
    for cmd in [0x20, 0x60, 0x67, 0xa0, 0xe3] {
        p.io_write(MASTER_CMD, cmd);
    }
    p.io_write(MASTER_CMD, 0x20);
    assert_eq!(p.in_service(0), 0);
    assert!(p.intr_pending(), "the request is still waiting");
    assert_eq!(p.acknowledge(), Some(0x24));
}

#[test]
fn a_specific_eoi_of_another_line_leaves_the_one_in_service() {
    let mut p = ready();
    p.raise_irq(4);
    assert_eq!(p.acknowledge(), Some(0x24));
    p.io_write(MASTER_CMD, 0x60); // specific EOI of line 0
    assert_eq!(p.in_service(0), 0x10);
    p.io_write(MASTER_CMD, 0x64);
    assert_eq!(p.in_service(0), 0);
}

#[test]
fn masked_lines_latch_but_are_not_delivered_until_unmasked() {
    let mut p = ready();
    p.io_write(MASTER_DATA, 0x11); // mask 0 and 4
    p.raise_irq(0);
    p.raise_irq(4);
    p.lower_irq(0);
    p.lower_irq(4);
    assert!(!p.intr_pending());
    assert_eq!(p.acknowledge(), None);
    p.io_write(MASTER_DATA, 0x10);
    assert_eq!(
        p.acknowledge(),
        Some(0x20),
        "the edge was kept while masked"
    );
    p.io_write(MASTER_CMD, 0x20);
    assert_eq!(p.acknowledge(), None, "IRQ 4 is still masked");
}

#[test]
fn a_line_held_high_is_one_edge_not_a_storm() {
    let mut p = ready();
    for _ in 0..1000 {
        p.raise_irq(0);
    }
    assert_eq!(p.acknowledge(), Some(0x20));
    p.io_write(MASTER_CMD, 0x20);
    assert_eq!(p.acknowledge(), None);
}

#[test]
fn icw1_in_the_middle_of_a_sequence_restarts_it() {
    let mut p = Pic8259::new();
    p.io_write(MASTER_CMD, 0x11);
    p.io_write(MASTER_DATA, 0x30); // ICW2
    p.io_write(MASTER_CMD, 0x11); // again: back to ICW2
    p.io_write(MASTER_DATA, 0x40);
    p.io_write(MASTER_DATA, 0x04);
    p.io_write(MASTER_DATA, 0x01);
    assert_eq!(p.vector_base(0), 0x40);
    assert_eq!(p.io_read(MASTER_DATA), Some(0), "mask cleared by ICW1");
}

#[test]
fn data_writes_before_icw1_are_masks_and_a_short_init_leaves_the_chip_unserving() {
    let mut p = Pic8259::new();
    p.io_write(MASTER_DATA, 0x0f);
    assert_eq!(p.mask(0), 0x0f);
    p.io_write(MASTER_CMD, 0x11);
    p.io_write(MASTER_DATA, 0x20);
    p.io_write(MASTER_DATA, 0x04); // ICW3; ICW4 never arrives
    p.raise_irq(0);
    assert!(!p.intr_pending(), "not initialised until ICW4");
    assert_eq!(p.acknowledge(), None);
    p.io_write(MASTER_DATA, 0x01);
    assert_eq!(p.acknowledge(), Some(0x20));
}

#[test]
fn an_acknowledge_with_nothing_pending_returns_none_and_changes_nothing() {
    let mut p = ready();
    assert_eq!(p.acknowledge(), None);
    assert_eq!(p.in_service(0) | p.in_service(1), 0);
}

#[test]
fn a_held_line_can_be_acknowledged_after_a_higher_priority_request_but_not_past_a_mask_or_an_in_service_input()
 {
    let mut pic = Pic8259::new();
    for (port, value) in [
        (MASTER_CMD, 0x11),
        (MASTER_DATA, 0x20),
        (MASTER_DATA, 0x04),
        (MASTER_DATA, 0x01),
        (SLAVE_CMD, 0x11),
        (SLAVE_DATA, 0x28),
        (SLAVE_DATA, 0x02),
        (SLAVE_DATA, 0x01),
        (MASTER_DATA, 0x00),
        (SLAVE_DATA, 0x00),
    ] {
        pic.io_write(port, value);
    }
    pic.raise_irq(14);
    assert_eq!(pic.next_irq(), Some(14));
    pic.raise_irq(0);
    assert_eq!(pic.next_irq(), Some(0));
    assert_eq!(pic.servable_vector(14), Some(0x2e));
    for (port, mask) in [(SLAVE_DATA, 0x40), (MASTER_DATA, 0x04)] {
        pic.io_write(port, mask);
        assert_eq!(pic.acknowledge_irq(14), None, "masked at {port:#x}");
        pic.io_write(port, 0);
    }
    assert_eq!(pic.acknowledge_irq(14), Some(0x2e));
    assert_eq!((pic.in_service(0), pic.in_service(1)), (0x04, 0x40));
    assert_eq!(pic.acknowledge(), Some(0x20), "IRQ 0 nests over it");
    pic.raise_irq(4);
    assert_eq!(pic.servable_vector(4), None, "IRQ 0 is in service");
    assert_eq!(pic.acknowledge_irq(4), None);
    assert_eq!(pic.servable_vector(2), None);
    assert_eq!(pic.servable_vector(16), None);
}
