//! The bytes of each built-in initramfs, pinned as length and FNV-1a hash so that moving or reshaping the builders
//! cannot change what a guest receives. Recorded before the builders left the monitor.

use hypervkit_initrd::net::net_probe_initrd;
use hypervkit_initrd::tty::serial_echo_initrd;
use hypervkit_initrd::{
    hvc_writer_initrd, kvp_daemon_initrd, kvp_daemon_initrd_for, net_sender_initrd,
    shutdown_responder_initrd, sleeper_initrd,
};

fn pin(bytes: &[u8]) -> (usize, u64) {
    let hash = bytes.iter().fold(0xcbf2_9ce4_8422_2325_u64, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    });
    (bytes.len(), hash)
}

#[test]
fn every_built_in_archive_has_the_recorded_bytes() {
    let built = [
        pin(&sleeper_initrd()),
        pin(&hvc_writer_initrd(b"hello from hvmkit\n")),
        pin(&net_sender_initrd()),
        pin(&shutdown_responder_initrd()),
        pin(&kvp_daemon_initrd()),
        pin(&kvp_daemon_initrd_for(40)),
        pin(&net_probe_initrd()),
        pin(&serial_echo_initrd()),
    ];
    assert_eq!(
        built,
        [
            (372, 314_317_915_412_679_790),
            (676, 8_617_811_126_458_564_689),
            (680, 2_019_298_102_904_674_730),
            (1828, 7_644_399_031_285_865_967),
            (1792, 11_354_993_158_568_255_697),
            (1792, 13_111_410_361_581_307_101),
            (3632, 4_988_352_922_789_300_920),
            (3784, 2_979_966_200_271_278_363),
        ]
    );
}
