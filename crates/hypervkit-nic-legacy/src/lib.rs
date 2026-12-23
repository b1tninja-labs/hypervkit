//! Pure models of legacy Ethernet cards: an NE2000 PCI ([`ne2k`]) and an Intel e1000 ([`e1000`]).
//!
//! Nothing here performs I/O or starts a partition. A caller routes the card's port or memory accesses to the model,
//! hands it the Ethernet frames the host side has for the guest, drains the frames the guest sent, and delivers the
//! interrupt line the model reports. The e1000 reads and writes guest memory through [`GuestMemory`](hypervkit_mem::GuestMemory); the NE2000 has
//! none (programmed I/O only).
//!
//! # Sources
//!
//! Every register fact comes from reading the `netdde` driver of the GNU Hurd installer image with a decompiler, not
//! from a datasheet (`docs/targets/legacy.md` sections 16.27 to 16.30: no datasheet is served by the catalogue). Each
//! constant says where it was read; a fact the driver does not show is marked `unconfirmed`.

#![allow(clippy::doc_markdown)] // register names are prose, not code
#![allow(clippy::must_use_candidate, clippy::missing_errors_doc)]

pub mod e1000;
pub mod ne2k;
