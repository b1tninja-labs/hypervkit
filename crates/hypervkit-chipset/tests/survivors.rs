//! Tests that kill the surviving mutants of `docs/mutation-audit-2026-12-19.md` for `hypervkit-chipset`.

use std::sync::Arc;

use hypervkit_chipset::ManualTime;
use hypervkit_chipset::rtc::{Civil, Rtc};

fn civil(hour: u8, minute: u8, second: u8) -> Civil {
    Civil {
        year: 2024,
        month: 6,
        day: 15,
        hour,
        minute,
        second,
    }
}

// rtc.rs:133 `self.hour < 24 -> self.hour <= 24`
#[test]
fn to_unix_rejects_hour_24() {
    assert!(civil(24, 0, 0).to_unix().is_none());
    assert!(civil(23, 0, 0).to_unix().is_some());
}

// rtc.rs:134 `self.minute < 60 -> self.minute <= 60`
#[test]
fn to_unix_rejects_minute_60() {
    assert!(civil(0, 60, 0).to_unix().is_none());
    assert!(civil(0, 59, 0).to_unix().is_some());
}

// rtc.rs:241 `i >= 0x0e -> i > 0x0e`
#[test]
fn load_nvram_keeps_register_0x0e_and_ignores_0x0d() {
    let mut r = Rtc::new(Arc::new(ManualTime::new(0)));
    let mut image = [0u8; 128];
    image[0x0d] = 0x5a;
    image[0x0e] = 0xa5;
    r.load_nvram(&image);
    assert_eq!(r.nvram()[0x0e], 0xa5);
    assert_eq!(
        r.nvram()[0x0d],
        0,
        "clock registers in the image are ignored"
    );
}
