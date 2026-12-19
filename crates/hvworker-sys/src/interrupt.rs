//! `WHvRequestInterrupt`: a safe description of `WHV_INTERRUPT_CONTROL` and the call that delivers it.
//!
//! Layout and prototype are from the Windows SDK 10.0.26100.0 headers (`docs/sources.md`, S9), x64 branch:
//!
//! - `WHV_INTERRUPT_TYPE`, `WHV_INTERRUPT_DESTINATION_MODE`, `WHV_INTERRUPT_TRIGGER_MODE`: `WinHvPlatformDefs.h:3442-3462`.
//! - `WHV_INTERRUPT_CONTROL`: `WinHvPlatformDefs.h:3464-3473`, `C_ASSERT(sizeof == 16)` at `:3475`. A `UINT64` bit
//!   field (`Type` bits 0-7, `DestinationMode` 8-11, `TriggerMode` 12-15, `TargetVtl` 16-23, reserved 24-63), then
//!   `UINT32 Destination` at byte 8 and `UINT32 Vector` at byte 12. Bit-field order is the MSVC one (low bits first);
//!   that is an assumption about the compiler, not something the header states.
//! - Prototype: `WinHvPlatform.h:246-252`: `HRESULT WHvRequestInterrupt(WHV_PARTITION_HANDLE, const
//!   WHV_INTERRUPT_CONTROL*, UINT32 InterruptControlSize)`.
//!
//! What the call means beyond the header (the meaning of `Destination`, partition setup it needs, error values) is not
//! confirmed here: `docs/virtio-transport-plan.md` U6.

#![allow(unsafe_code)]

use crate::{HResult, Partition, ffi};

/// `WHV_INTERRUPT_TYPE` (`WinHvPlatformDefs.h:3442-3450`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum InterruptType {
    /// `WHvX64InterruptTypeFixed` = 0.
    Fixed = 0,
    /// `WHvX64InterruptTypeLowestPriority` = 1.
    LowestPriority = 1,
    /// `WHvX64InterruptTypeNmi` = 4.
    Nmi = 4,
    /// `WHvX64InterruptTypeInit` = 5.
    Init = 5,
    /// `WHvX64InterruptTypeSipi` = 6.
    Sipi = 6,
    /// `WHvX64InterruptTypeLocalInt1` = 9.
    LocalInt1 = 9,
}

/// `WHV_INTERRUPT_DESTINATION_MODE` (`WinHvPlatformDefs.h:3452-3456`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DestinationMode {
    /// `WHvX64InterruptDestinationModePhysical` = 0.
    Physical = 0,
    /// `WHvX64InterruptDestinationModeLogical` = 1.
    Logical = 1,
}

/// `WHV_INTERRUPT_TRIGGER_MODE` (`WinHvPlatformDefs.h:3458-3462`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TriggerMode {
    /// `WHvX64InterruptTriggerModeEdge` = 0.
    Edge = 0,
    /// `WHvX64InterruptTriggerModeLevel` = 1.
    Level = 1,
}

/// A `WHV_INTERRUPT_CONTROL` (x64, 16 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterruptControl {
    /// `Type`.
    pub interrupt_type: InterruptType,
    /// `DestinationMode`.
    pub destination_mode: DestinationMode,
    /// `TriggerMode`.
    pub trigger_mode: TriggerMode,
    /// `TargetVtl` (`WHV_VTL`); zero for an ordinary guest.
    pub target_vtl: u8,
    /// `Destination`: the target APIC id (meaning in logical mode not confirmed here).
    pub destination: u32,
    /// `Vector`.
    pub vector: u32,
}

/// The wire form: `WHV_INTERRUPT_CONTROL` as the header lays it out.
#[repr(C)]
#[derive(Clone, Copy)]
struct RawInterruptControl {
    bits: u64,
    destination: u32,
    vector: u32,
}

const _: () = assert!(size_of::<RawInterruptControl>() == 16);

impl InterruptControl {
    /// A fixed, physical-destination, edge-triggered interrupt to APIC id `destination` with `vector`.
    #[must_use]
    pub fn fixed(destination: u32, vector: u8) -> Self {
        Self {
            interrupt_type: InterruptType::Fixed,
            destination_mode: DestinationMode::Physical,
            trigger_mode: TriggerMode::Edge,
            target_vtl: 0,
            destination,
            vector: u32::from(vector),
        }
    }

    /// The 16 bytes of `WHV_INTERRUPT_CONTROL`, little endian, as passed to `WHvRequestInterrupt`.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 16] {
        let bits = u64::from(self.interrupt_type as u8)
            | (u64::from(self.destination_mode as u8) << 8)
            | (u64::from(self.trigger_mode as u8) << 12)
            | (u64::from(self.target_vtl) << 16);
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&bits.to_le_bytes());
        out[8..12].copy_from_slice(&self.destination.to_le_bytes());
        out[12..16].copy_from_slice(&self.vector.to_le_bytes());
        out
    }

    /// Decodes an x86 MSI message (`address`, `data`) into an interrupt request.
    ///
    /// **The MSI layout used here is NOT confirmed from a primary source in this repository** (the Intel SDM is not in
    /// `primarysource`; `docs/virtio-transport-plan.md` U7). It is the layout the author recalls:
    ///
    /// - address bits 31:20 must be `0xFEE` (the MSI window); bits 19:12 are the destination APIC id; bit 3 is the
    ///   redirection hint; bit 2 is the destination mode (0 physical, 1 logical). Address bits 63:32 (an extended
    ///   destination id) are ignored.
    /// - data bits 7:0 are the vector; bits 10:8 the delivery mode (0 fixed, 1 lowest priority, 4 NMI, 5 INIT);
    ///   bit 15 is the trigger mode (0 edge, 1 level). Bit 14 (level assert) is ignored.
    ///
    /// Choices that are this function's, not the specification's: fixed delivery with the redirection hint set is
    /// reported as lowest priority; delivery modes 2 (SMI), 3, 6 (reserved/SIPI) and 7 (`ExtINT`) return `None`.
    /// A wrong layout here would fail only on a real guest, so check it against the SDM before relying on it.
    #[must_use]
    pub fn from_msi(address: u64, data: u32) -> Option<Self> {
        if (address >> 20) & 0xfff != 0xfee {
            return None;
        }
        let destination = ((address >> 12) & 0xff) as u32;
        let redirection_hint = (address >> 3) & 1 != 0;
        let destination_mode = if (address >> 2) & 1 != 0 {
            DestinationMode::Logical
        } else {
            DestinationMode::Physical
        };
        let vector = data & 0xff;
        let interrupt_type = match (data >> 8) & 0x7 {
            0 if redirection_hint => InterruptType::LowestPriority,
            0 => InterruptType::Fixed,
            1 => InterruptType::LowestPriority,
            4 => InterruptType::Nmi,
            5 => InterruptType::Init,
            _ => return None,
        };
        let trigger_mode = if (data >> 15) & 1 != 0 {
            TriggerMode::Level
        } else {
            TriggerMode::Edge
        };
        Some(Self {
            interrupt_type,
            destination_mode,
            trigger_mode,
            target_vtl: 0,
            destination,
            vector,
        })
    }
}

impl Partition {
    /// Asks the platform to deliver an interrupt to the partition (`WHvRequestInterrupt`).
    ///
    /// Semantics beyond the header (local APIC emulation required, thread rules, error values) are unconfirmed:
    /// `docs/virtio-transport-plan.md` U6.
    ///
    /// # Errors
    ///
    /// The failed `HRESULT`.
    pub fn request_interrupt(&self, control: InterruptControl) -> Result<(), HResult> {
        let bytes = control.to_bytes();
        let raw = RawInterruptControl {
            bits: u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]),
            destination: control.destination,
            vector: control.vector,
        };
        // SAFETY: `raw` is a live 16-byte `repr(C)` value laid out as `WHV_INTERRUPT_CONTROL`; the size passed is its
        // size; the handle is live.
        let hr = unsafe {
            ffi::WHvRequestInterrupt(
                self.handle,
                core::ptr::addr_of!(raw).cast(),
                u32::try_from(size_of::<RawInterruptControl>()).unwrap_or(16),
            )
        };
        if hr < 0 { Err(HResult(hr)) } else { Ok(()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_encodes_header_layout() {
        let b = InterruptControl::fixed(3, 0x41).to_bytes();
        assert_eq!(&b[..8], &[0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&b[8..12], &3u32.to_le_bytes());
        assert_eq!(&b[12..16], &0x41u32.to_le_bytes());
    }

    #[test]
    fn mode_bits_land_in_their_fields() {
        let c = InterruptControl {
            interrupt_type: InterruptType::LowestPriority,
            destination_mode: DestinationMode::Logical,
            trigger_mode: TriggerMode::Level,
            target_vtl: 2,
            destination: 0,
            vector: 0,
        };
        let bits = u64::from_le_bytes(c.to_bytes()[..8].try_into().unwrap());
        assert_eq!(bits, 1 | (1 << 8) | (1 << 12) | (2 << 16));
    }

    #[test]
    fn msi_basic_fixed_edge() {
        // dest 5, physical, no hint; vector 0x30, fixed, edge.
        let c = InterruptControl::from_msi(0xFEE0_0000 | (5 << 12), 0x30).unwrap();
        assert_eq!(c.interrupt_type, InterruptType::Fixed);
        assert_eq!(c.destination_mode, DestinationMode::Physical);
        assert_eq!(c.trigger_mode, TriggerMode::Edge);
        assert_eq!(c.destination, 5);
        assert_eq!(c.vector, 0x30);
    }

    #[test]
    fn msi_logical_level_and_hint() {
        let c =
            InterruptControl::from_msi(0xFEE0_0000 | (0xff << 12) | 0b1100, 0x8000 | 0x77).unwrap();
        assert_eq!(c.interrupt_type, InterruptType::LowestPriority);
        assert_eq!(c.destination_mode, DestinationMode::Logical);
        assert_eq!(c.trigger_mode, TriggerMode::Level);
        assert_eq!(c.destination, 0xff);
        assert_eq!(c.vector, 0x77);
    }

    #[test]
    fn msi_delivery_modes_and_rejections() {
        let a = 0xFEE0_0000;
        assert_eq!(
            InterruptControl::from_msi(a, 1 << 8)
                .unwrap()
                .interrupt_type,
            InterruptType::LowestPriority
        );
        assert_eq!(
            InterruptControl::from_msi(a, 4 << 8)
                .unwrap()
                .interrupt_type,
            InterruptType::Nmi
        );
        assert!(InterruptControl::from_msi(a, 7 << 8).is_none());
        assert!(InterruptControl::from_msi(a, 2 << 8).is_none());
        assert!(InterruptControl::from_msi(0xFED0_0000, 0x30).is_none());
    }
}
