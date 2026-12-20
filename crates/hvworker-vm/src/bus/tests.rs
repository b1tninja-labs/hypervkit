use super::*;
use crate::clock::ManualClock;

fn bus() -> PortBus {
    PortBus::new(Arc::new(ManualClock::new()))
}

const IN8: IoAccess = IoAccess {
    write: false,
    size: 1,
};
const OUT8: IoAccess = IoAccess {
    write: true,
    size: 1,
};

#[test]
fn the_access_word_decodes_direction_and_width() {
    // The prototype's reading: info = word >> 32, bit 0 write, bits 1-3 size.
    assert_eq!(
        IoAccess::decode(1 << 32 | 1 << 33),
        IoAccess {
            write: true,
            size: 1
        }
    );
    assert_eq!(
        IoAccess::decode(2 << 33),
        IoAccess {
            write: false,
            size: 2
        }
    );
    assert_eq!(IoAccess::decode(4 << 33).size, 4);
    assert_eq!(
        IoAccess::decode(0).size,
        4,
        "an unknown width is taken as 4"
    );
    // Bits below 32 belong to something else and are ignored.
    assert_eq!(IoAccess::decode(0xffff_ffff), IoAccess::decode(0));
    assert_eq!(
        IoAccess {
            write: false,
            size: 2
        }
        .mask(),
        0xffff
    );
}

#[test]
fn a_read_merges_into_rax_the_way_the_processor_does() {
    let wide = 0x1122_3344_5566_7788u64;
    let access = |size| IoAccess { write: false, size };
    assert_eq!(merge_read(wide, 0xab, access(1)), 0x1122_3344_5566_77ab);
    assert_eq!(merge_read(wide, 0xabcd, access(2)), 0x1122_3344_5566_abcd);
    assert_eq!(merge_read(wide, 0xaabb_ccdd, access(4)), 0xaabb_ccdd);
}

#[test]
fn serial_output_goes_to_the_uart_and_the_port_is_counted() {
    let mut bus = bus();
    for byte in b"ok" {
        assert_eq!(bus.handle(0x3f8, OUT8, u64::from(*byte)), u64::from(*byte));
    }
    assert_eq!(bus.uart().output(), b"ok");
    assert_eq!(bus.counts().get(&0x3f8), Some(&2));
    // The line status register tells the guest the transmitter is empty.
    assert_eq!(bus.handle(0x3fd, IN8, 0xffff_ff00), 0xffff_ff60);
}

#[test]
fn an_unclaimed_read_is_all_ones_of_the_access_width() {
    let mut bus = bus();
    assert_eq!(bus.read(0x1234, IN8), 0xff);
    assert_eq!(
        bus.read(
            0x1234,
            IoAccess {
                write: false,
                size: 2
            }
        ),
        0xffff
    );
    assert_eq!(
        bus.read(
            0x1234,
            IoAccess {
                write: false,
                size: 4
            }
        ),
        0xffff_ffff
    );
    assert_eq!(bus.handle(0x1234, IN8, 0), 0xff);
    // An unclaimed write is dropped, but still counted.
    assert_eq!(bus.handle(0x1234, OUT8, 7), 7);
    assert_eq!(bus.counts().get(&0x1234), Some(&2));
}

#[test]
fn cmos_reads_zero_at_0x71_and_all_ones_at_0x70() {
    let mut bus = bus();
    assert_eq!(bus.handle(0x71, IN8, 0xff), 0);
    assert_eq!(bus.handle(0x70, IN8, 0), 0xff);
    assert_eq!(bus.handle(0x70, OUT8, 0x0a), 0x0a);
}

#[test]
fn config_ports_are_all_ones_until_the_empty_bus_is_installed() {
    let w32 = IoAccess {
        write: true,
        size: 4,
    };
    let r32 = IoAccess {
        write: false,
        size: 4,
    };
    let mut bus = bus();
    bus.handle(0xcf8, w32, 0x8000_0000);
    assert_eq!(
        bus.handle(0xcf8, r32, 0),
        0xffff_ffff,
        "no readback: the failing case"
    );
    let mut bus = self::bus();
    bus.set_empty_pci();
    bus.handle(0xcf8, w32, 0x8000_0000);
    assert_eq!(bus.handle(0xcf8, r32, 0), 0x8000_0000);
    assert_eq!(bus.counts().get(&0xcf8), Some(&2));
    // Other ports are unaffected.
    assert_eq!(bus.handle(0x1234, IN8, 0), 0xff);
    assert_eq!(bus.empty_pci().unwrap().accesses, 2);
}

#[test]
fn the_pit_ports_reach_the_timer() {
    let clock = Arc::new(ManualClock::new());
    let mut bus = PortBus::new(clock.clone());
    for (port, value) in [(0x43, 0xb0), (0x42, 0x00), (0x42, 0x10)] {
        bus.handle(port, OUT8, value);
    }
    assert_eq!(bus.handle(0x61, IN8, 0) & 0x20, 0);
    clock.advance(std::time::Duration::from_millis(4)); // 4772 ticks of a 4096-tick count
    assert_eq!(bus.handle(0x61, IN8, 0) & 0x20, 0x20);
    assert_eq!(bus.counts().get(&0x61), Some(&2));
}

#[test]
fn a_port_count_saturates_instead_of_overflowing() {
    let mut b = bus();
    b.counts.insert(0x80, u32::MAX - 1);
    b.count(0x80);
    assert_eq!(b.counts()[&0x80], u32::MAX);
    b.count(0x80);
    b.handle(0x80, OUT8, 0);
    assert_eq!(b.counts()[&0x80], u32::MAX, "stays at the maximum");
}
