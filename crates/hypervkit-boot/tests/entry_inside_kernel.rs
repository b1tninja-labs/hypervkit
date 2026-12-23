//! The 64-bit entry point is 0x200 past the load address: a plan must not start the guest where the image put nothing.

use hypervkit_boot::boot::{self, BootError};
use hypervkit_boot::setup::SetupError;

const RAM: u64 = 256 << 20;

/// A 64-bit-capable image with `protected` bytes after its four setup sectors.
fn image(pref: u64, init_size: u32, protected: usize) -> Vec<u8> {
    let mut k = vec![0u8; 5 * 512 + protected];
    k[0x201] = 0x6a;
    k[0x202..0x206].copy_from_slice(b"HdrS");
    k[0x236] = 1;
    k[0x258..0x260].copy_from_slice(&pref.to_le_bytes());
    k[0x260..0x264].copy_from_slice(&init_size.to_le_bytes());
    k
}

const REFUSED: BootError = BootError::Setup(SetupError::TooShort);

#[test]
fn an_entry_point_outside_ram_is_refused() {
    // No code, no init area, loaded at the end of RAM: `rip` would be RAM + 0x200.
    let k = image(RAM, 0, 0);
    assert_eq!(boot::plan(&k, &[], "", RAM, 1).unwrap_err(), REFUSED);
}

#[test]
fn an_entry_point_inside_the_initramfs_is_refused() {
    // The kernel ends at 0x1FF_FF00, so the initramfs starts at 0x200_0000, which is also load + 0x200.
    let k = image(0x1FF_FE00, 0, 0x100);
    assert_eq!(
        boot::plan(&k, &[0xCC; 64], "", RAM, 1).unwrap_err(),
        REFUSED
    );
}

#[test]
fn the_kernel_must_reach_past_its_entry_point() {
    for (init_size, protected) in [(0, 0x200), (0x200, 0)] {
        let k = image(0x100_0000, init_size, protected);
        assert_eq!(boot::plan(&k, &[], "", RAM, 1).unwrap_err(), REFUSED);
    }
    for (init_size, protected) in [(0, 0x201), (0x201, 0)] {
        let k = image(0x100_0000, init_size, protected);
        assert_eq!(
            boot::plan(&k, &[], "", RAM, 1).unwrap().entry.rip,
            0x100_0200
        );
    }
}
