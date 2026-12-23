//! Round 5 survivor of `ata.rs:606` (docs/mutation-audit-round5-2026-12-20.md, row 29): `SET FEATURES` raises the
//! interrupt in both compatibility levels. The command value is unconfirmed (from memory), as in `ata_compat.rs`.
#![allow(clippy::missing_panics_doc)]

use hypervkit_virtio::MemBackend;
use hypervkit_virtio::ata::{
    AtaCompat, AtaDisk, CMD_SET_FEATURES, REG_ERROR, REG_STATUS, ST_DRDY, ST_DSC,
};

#[test]
fn set_features_raises_the_interrupt_in_both_compat_levels() {
    assert_eq!(CMD_SET_FEATURES, 0xef);
    for compat in [AtaCompat::Strict, AtaCompat::Legacy] {
        let mut d = AtaDisk::with_compat(MemBackend::new(64), compat);
        d.write_reg(REG_ERROR, 0x03);
        d.write_reg(REG_STATUS, CMD_SET_FEATURES);
        assert!(d.irq_pending(), "{compat:?}: the command interrupts");
        assert_eq!(
            d.read_reg(REG_STATUS),
            ST_DRDY | ST_DSC,
            "{compat:?}: no error"
        );
        assert!(
            !d.irq_pending(),
            "{compat:?}: the status read acknowledges it"
        );
        assert_eq!(d.read_reg(REG_ERROR), 0, "{compat:?}");
        assert_eq!(d.stats().errors, 0, "{compat:?}");
    }
}
