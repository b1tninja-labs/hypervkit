//! Pure models of the legacy chipset devices a UEFI or Windows guest probes: an I/O APIC ([`ioapic`]), an HPET
//! ([`hpet`]), an MC146818-style RTC and CMOS ([`rtc`]), a dual 8259 PIC ([`pic`]), channel 0 of the 8254 PIT ([`pit`]) and a
//! 16550 UART with a receive path ([`uart`]); and the small legacy PC devices a Multiboot or BSD-era kernel probes
//! ([`pcmisc`]: 8042 [`i8042`], port 0x92, 8237 register stubs [`dma`], VGA register stubs [`vga`]; CMOS memory bytes
//! [`cmos_map`]).
//!
//! No `unsafe`, no I/O, no threads, no dependencies. Time enters through the [`Clock`] and [`TimeSource`] traits; an
//! interrupt leaves as a small value ([`ioapic::Delivery`], [`hpet::Fire`]) that the caller converts to whatever the
//! host needs (for example a `WHV_INTERRUPT_CONTROL`). See `README.md` for what was confirmed against a source and what
//! was written from memory: **every register layout in this crate, except the ACPI table structures, is unconfirmed**.

// Register models move values between 8, 16, 32 and 64 bits and between signed calendar arithmetic and unsigned register
// fields on purpose; every such cast is masked or range-checked at its site or is the documented hardware wrap.
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::struct_excessive_bools,
    clippy::doc_markdown,
    clippy::match_same_arms,
    clippy::too_many_lines
)]

pub mod clock;
pub mod cmos_map;
pub mod dma;
pub mod hpet;
pub mod i8042;
pub mod ioapic;
pub mod pcmisc;
pub mod pic;
pub mod pit;
pub mod rtc;
pub mod uart;
pub mod vga;

pub use clock::{Clock, ManualClock, ManualTime, TimeSource};
