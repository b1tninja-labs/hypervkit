//! A pure model of a PCI function bus that a guest enumerates through configuration mechanism #1 (I/O ports
//! `0xCF8` address and `0xCFC..=0xCFF` data) or through a memory-mapped ECAM window. Nothing here performs I/O or
//! touches a partition: a caller routes port, ECAM and BAR accesses to [`PciBus`] and delivers the MSI-X messages
//! it returns.
//!
//! # Sources
//!
//! Each constant cites its source with one of these tags; `README.md` says how each was read and lists what is
//! unconfirmed.
//!
//! - `pci_regs.h`: the Linux kernel header `include/uapi/linux/pci_regs.h`, read from the GitHub blob view.
//! - `virtio:virtio-1.4§4.1.4` and `§4.1.2`: OASIS VIRTIO 1.4 cs01, read through the `primarysource` `virtio_*` tools.
//! - `unconfirmed`: no primary source was read; the value is from the author's knowledge of the PCI Local Bus
//!   Specification and must be checked against it.

#![allow(clippy::doc_markdown)] // register and feature names are prose, not code
#![allow(clippy::must_use_candidate, clippy::missing_errors_doc)]
// The `expect`s state invariants the bus or builder just established (a decoded slot holds a function).
#![allow(clippy::missing_panics_doc)]
// Config-space fields are narrowed from wider values only after masking or bounds checks.
#![allow(clippy::cast_possible_truncation)]

pub mod address;
pub mod bus;
pub mod function;
pub mod msix;

pub use address::{
    CONFIG_ADDRESS_PORT, CONFIG_DATA_PORT, ConfigAddress, ECAM_BYTES_PER_BUS, EcamAddress,
};
pub use bus::{BarHandler, BarHit, HitTarget, PciBus};
pub use function::{
    BarKind, BarRange, BarSpec, Function, FunctionBuilder, PciError, Space, VirtioCap, command, reg,
};
pub use msix::{MsixConfig, MsixEntry, MsixMessage, MsixTable};
