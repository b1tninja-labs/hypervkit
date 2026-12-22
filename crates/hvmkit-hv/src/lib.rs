//! Documented facts of the Hyper-V synthetic interface ("Hv#1"), as recorded for `hvworker`.
//!
//! Sources, by short name (all read 2026-12-17 from local copies, not catalogue-backed; page numbers are printed
//! page numbers taken from text extraction and unchecked against the PDF images):
//!
//! - **TLFS 6.0b**: Hypervisor Top Level Functional Specification v6.0b. Notes: `hvworker-src-tlfs.md`.
//! - **HVREQ**: "Requirements for Implementing the Microsoft Hypervisor Interface", 13 June 2012. Notes:
//!   `hvworker-src-hvif.md`. Older than the TLFS 6.0b; its bit names are the older ones.
//! - **observed in binary, not catalogue-backed**: `winhvr.sys` read in Ghidra (`ghidra-kernel-images.md`).
//!
//! The tests check this code against the cited notes, not against Microsoft. Nothing here calls the OS, WHP or a
//! hypervisor, and a fact the notes call unknown is left out and marked `TODO(src)`.

// The docs cite hex literals and spec names in running prose; backticking every one would bury the citations.
#![allow(clippy::doc_markdown)]

pub mod cpuid;
pub mod hypercall;
pub mod ic;
pub mod msr;
pub mod reftime;
pub mod synic;
