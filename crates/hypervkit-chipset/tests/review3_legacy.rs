//! Security review 3 (`docs/security-review-3-2026-12-20.md`): the legacy PC devices against a guest that writes anything to any
//! port. Pure models, no partition. Every test here passes today; they pin the properties the review relied on.

#![allow(clippy::cast_possible_truncation)]

use hypervkit_chipset::cmos_map;
use hypervkit_chipset::pcmisc::{LegacyPc, PORT_SYSCTL_A};

/// A fixed-seed generator: no wall clock, no dependency.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }
}

// Not a finding: 1 000 000 byte accesses to every port of the 16-bit space, interleaved reads and writes, reach no panic
// (the VGA DAC and attribute flip-flops, the DMA byte pointer, the 8042 argument states), the 8042 output buffer stays at
// its cap and every counter keeps its meaning.
#[test]
fn a_million_arbitrary_accesses_never_panic_and_the_buffers_stay_bounded() {
    let mut pc = LegacyPc::new();
    let mut rng = Lcg(0x5eed_0003);
    let mut claimed = 0u64;
    for _ in 0..1_000_000 {
        let r = rng.next();
        // Half the traffic on the devices' own ranges, half anywhere.
        let port = if r & 1 == 0 {
            match (r >> 1) % 6 {
                0 => {
                    if (r >> 4) & 1 == 0 {
                        0x60
                    } else {
                        0x64
                    }
                }
                1 => 0x92,
                2 => (r >> 8) as u16 & 0x0F,
                3 => 0x80 + ((r >> 8) as u16 & 0x0F),
                4 => 0xC0 + ((r >> 8) as u16 & 0x1F),
                _ => 0x3B4 + ((r >> 8) as u16 & 0x2F),
            }
        } else {
            (r >> 8) as u16
        };
        let value = (r >> 24) as u8;
        if (r >> 20) & 1 == 0 {
            claimed += u64::from(pc.write(port, value));
        } else if pc.read(port).is_some() {
            claimed += 1;
        }
        assert!(pc.kbc().pending_output() <= hypervkit_chipset::i8042::OUTPUT_CAP);
    }
    assert!(claimed > 100_000, "the generator reached the devices");
    let counts = pc.counts();
    assert_eq!(
        counts.accesses(),
        u64::from(counts.kbc)
            + u64::from(counts.sysctl)
            + u64::from(counts.dma)
            + u64::from(counts.vga)
    );
}

// Not a finding: the usual `in al,0x92; or al,2; out 0x92,al` A20 enable does not ask for a reset, because bit 0 reads
// back as 0; a write of bit 0 does, and the request is latched.
#[test]
fn the_fast_a20_idiom_is_not_a_reset_and_bit_zero_is() {
    let mut pc = LegacyPc::new();
    let v = pc.read(PORT_SYSCTL_A).unwrap();
    assert_eq!(v & 1, 0);
    pc.write(PORT_SYSCTL_A, v | 2);
    assert!(!pc.reset_requested());
    pc.write(PORT_SYSCTL_A, 0xFF);
    assert!(pc.reset_requested());
    // Latched: nothing the guest writes afterwards clears it.
    pc.write(PORT_SYSCTL_A, 0);
    assert!(pc.reset_requested());
}

// Not a finding: a data byte of 0xFE (to port 0x60) after a command that takes an argument is an argument, not the reset
// command; the reset command is a write to port 0x64 only.
#[test]
fn a_0xfe_data_byte_is_not_the_reset_command() {
    let mut pc = LegacyPc::new();
    pc.write(0x64, 0x60); // write the command byte
    pc.write(0x60, 0xFE);
    pc.write(0x64, 0xD1); // write the output port
    pc.write(0x60, 0xFE);
    pc.write(0x60, 0xFE); // a keyboard command
    assert!(!pc.reset_requested());
    pc.write(0x64, 0xFE);
    assert!(pc.reset_requested());
}

// Not a finding: the CMOS image is a function of the RAM size alone and never panics for any size, including above the
// 16-bit fields and `u64::MAX`.
#[test]
fn the_cmos_image_saturates_for_any_ram_size() {
    for ram in [0u64, 1, 1 << 20, 16 << 20, 64 << 20, 4 << 30, u64::MAX] {
        let image = cmos_map::image(ram);
        let ext = u16::from_le_bytes([image[0x17], image[0x18]]);
        assert_eq!(ext, cmos_map::extended_kib(ram));
        let sum: u16 = image[0x10..=0x2D]
            .iter()
            .fold(0u16, |s, b| s.wrapping_add(u16::from(*b)));
        assert_eq!(u16::from_be_bytes([image[0x2E], image[0x2F]]), sum);
    }
}
