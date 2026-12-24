//! What a guest kernel needs from its "firmware" before it runs: the bzImage setup header, and ACPI tables.
//!
//! The ACPI layouts come from the ACPI Specification 6.6 through the `primarysource` `uefi` tools (RSDP §5.2.5.3,
//! description header §5.2.6, FADT §5.2.9 with Tables 5.9 and 5.10, MADT §5.2.12 with Tables 5.19 to 5.23), read
//! 2026-12-17. The setup-header offsets were **observed in the WSL2 kernel image on this host** (`docs/linux-guest-plan.md`)
//! and are not catalogue-backed: the Linux boot protocol document is not in the local sources yet. Nothing here
//! calls the OS.

// The docs cite spec names and hex literals in running prose.
#![allow(clippy::doc_markdown)]
#![cfg_attr(test, allow(clippy::assert_is_empty))]

pub mod acpi;
pub mod boot;
pub mod bootinfo;
pub mod elf;
pub mod loader;
pub mod multiboot;
pub mod multiboot_layout;
pub mod setup;
pub mod smp_tables;
