//! Transport-independent core of a virtio device model, pure and free of I/O: the virtio-mmio version 2 register
//! window ([`MmioDevice`]), split virtqueues over a [`GuestMemory`](hypervkit_mem::GuestMemory) ([`Queue`]) and one trivial device on top
//! ([`RngDevice`], the entropy device). Nothing here touches a partition; a caller owns the guest memory, routes
//! MMIO accesses to the device and raises the interrupt line when told to.
//!
//! Every register offset, feature bit and structure layout cites the specification as `virtio:<ref>` (OASIS
//! VIRTIO 1.4, committee specification 01, read through the `primarysource` `virtio_*` tools).

#![allow(clippy::doc_markdown)] // register and feature names are prose, not code
#![allow(clippy::must_use_candidate, clippy::missing_errors_doc)]

pub mod ata;
pub mod atapi;
pub mod balloon;
pub mod blk;
pub mod console;
pub mod device;
pub mod gpu;
pub mod ide;
pub mod mmio;
pub mod net;
pub mod pci;
pub mod queue;
pub mod rng;
pub mod vsock;

pub use ata::{AtaCompat, AtaDisk};
pub use atapi::{AtapiCdrom, AtapiStats};
pub use balloon::BalloonDevice;
pub use blk::{BlkDevice, BlkError, BlockBackend, MemBackend, ReadOnlyMemBackend};
pub use console::ConsoleDevice;
pub use device::{Served, VirtioDevice};
pub use gpu::GpuDevice;
pub use ide::IdeChannel;
pub use mmio::{MmioDevice, MmioEvent};
pub use net::{EchoBackend, LoopbackBackend, NetBackend, NetDevice};
pub use pci::{Interrupts, PciEvent, VirtioPciDevice};
pub use queue::{Buffer, Chain, Queue, QueueError, QueueLayout};
pub use rng::{EntropyDevice, EntropySource, RngDevice};
pub use vsock::{VsockBackend, VsockDevice};
