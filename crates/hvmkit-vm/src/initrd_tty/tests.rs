//! The program cannot be run without a guest (`hvworker/tests/serial_stdin_real.rs` does that); these check what can be
//! checked on the bytes.

use super::*;

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn the_archive_has_the_serial_device_the_log_device_proc_and_init() {
    let cpio = serial_echo_initrd();
    for name in [
        "dev/ttyS0\0",
        "dev/kmsg\0",
        "proc\0",
        "init\0",
        "TRAILER!!!\0",
    ] {
        assert!(contains(&cpio, name.as_bytes()), "{name:?}");
    }
    for text in [READY, GOT, OPEN_FAILED, OPENED] {
        assert!(contains(&cpio, text.as_bytes()), "{text:?}");
    }
}

#[test]
fn every_rip_relative_reference_lands_inside_the_program() {
    let code = serial_echo_code();
    // `lea rdi/rsi/rdx, [rip + rel32]` (48 8d 3d/35/15).
    let mut seen = 0;
    for at in 0..code.len() - 7 {
        if code[at] == 0x48 && code[at + 1] == 0x8d && [0x3d, 0x35, 0x15].contains(&code[at + 2]) {
            let rel = i32::from_le_bytes(code[at + 3..at + 7].try_into().unwrap());
            let target = i64::try_from(at + 7).unwrap() + i64::from(rel);
            assert!((0..i64::try_from(code.len()).unwrap()).contains(&target));
            seen += 1;
        }
    }
    assert!(seen > 10, "{seen}");
}
