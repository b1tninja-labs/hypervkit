//! Small pieces of the guest platform the monitor and [`Vm`] build on: the guest-memory adapter for the VMBus ring code, the
//! ACPI power-management and chipset descriptions, the RTC start time and the synthetic-features buffer.

use super::{
    PM1A_CNT_PORT, PM1A_EVT_PORT, S5_SLP_TYP, SCI_INT, SLEEP_CONTROL_PORT, SLEEP_STATUS_PORT,
};
use hypervkit_vmbus::PageMemory;
use hypervkit_whv::GuestMemory;

/// Guest memory as the VMBus ring code sees it.
pub(super) struct Mem<'a>(pub(super) &'a mut GuestMemory);

impl PageMemory for Mem<'_> {
    fn read(&self, gpa: u64, len: usize) -> Option<Vec<u8>> {
        self.0.read(usize::try_from(gpa).ok()?, len)
    }

    fn write(&mut self, gpa: u64, bytes: &[u8]) -> bool {
        usize::try_from(gpa).is_ok_and(|at| self.0.write(at, bytes))
    }
}

/// The 16-byte `WHV_SYNTHETIC_PROCESSOR_FEATURES_BANKS` buffer: bank count 1, then bank 0.
/// The power-management registers every guest of a [`Vm`] is told about.
pub(super) fn power_management() -> hypervkit_boot::acpi::PowerManagement {
    hypervkit_boot::acpi::PowerManagement {
        pm1a_evt_blk: PM1A_EVT_PORT,
        pm1a_cnt_blk: PM1A_CNT_PORT,
        sci_int: SCI_INT,
        slp_typ_s5: S5_SLP_TYP,
        hw_reduced: true,
        sleep_control: SLEEP_CONTROL_PORT,
        sleep_status: SLEEP_STATUS_PORT,
    }
}

/// The MADT's description of the chipset: one I/O APIC whose ID is the processor count (so that it differs from every local
/// APIC ID), at [`crate::chipset_host::IOAPIC_BASE`], GSI base 0, and no interrupt source override.
pub(super) fn chipset_tables(cpus: u8) -> hypervkit_boot::acpi::Chipset {
    hypervkit_boot::acpi::Chipset {
        ioapic: hypervkit_boot::acpi::IoApicEntry {
            id: cpus,
            address: u32::try_from(crate::chipset_host::IOAPIC_BASE).unwrap_or(0xFEC0_0000),
            gsi_base: 0,
        },
        overrides: Vec::new(),
        rtc_irq: Some(crate::chipset_host::RTC_PIN),
        com1: false,
    }
}

/// The host's calendar time as Unix seconds, the RTC's starting point.
pub(super) fn wall_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| i64::try_from(since.as_secs()).unwrap_or(0))
}

pub(super) fn features_buffer(bits: u64) -> [u8; 16] {
    let mut buffer = [0u8; 16];
    buffer[..4].copy_from_slice(&1u32.to_le_bytes());
    buffer[8..].copy_from_slice(&bits.to_le_bytes());
    buffer
}

/// The channel message type at the front of a posted slot (payload starts at +16).
pub(super) fn slot_kind(slot: &[u8]) -> u32 {
    slot.get(16..20)
        .and_then(|b| b.try_into().ok())
        .map_or(0, u32::from_le_bytes)
}
