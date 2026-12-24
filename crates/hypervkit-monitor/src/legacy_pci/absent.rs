//! [`LegacyPci`] in a build without the feature `legacy-nic`: a type with no value, so that the code that routes to a card
//! compiles and cannot run. [`crate::assemble::VmConfig::check_legacy`] refuses a configured card before this is reached.

use super::{ConfigAccess, LegacyLink, LegacyNicKind, LegacyPciCounters};
use crate::bus::IoAccess;
use hypervkit_mem::GuestMemory as NicMemory;
use hypervkit_pci::{PciBus, PciError};

/// The bus and the card: none in this build.
#[derive(Debug)]
pub enum LegacyPci {}

impl LegacyPci {
    /// There is no card to build. The error is not shown: the configuration is refused first.
    ///
    /// # Errors
    ///
    /// Always.
    pub fn new(_kind: LegacyNicKind, _mac: [u8; 6]) -> Result<Self, PciError> {
        Err(PciError::CapabilityListFull)
    }

    /// Unreachable: there is no value of this type.
    pub fn claims(&mut self, _port: u16) -> bool {
        match *self {}
    }

    /// Unreachable.
    #[must_use]
    pub fn config_trace(&self) -> &[ConfigAccess] {
        match *self {}
    }

    /// Unreachable.
    #[must_use]
    pub fn trace_line(&self) -> String {
        match *self {}
    }

    /// Unreachable.
    #[must_use]
    pub fn report_line(&self) -> String {
        match *self {}
    }

    /// Unreachable.
    pub fn read(&mut self, _port: u16, _access: IoAccess) -> u32 {
        match *self {}
    }

    /// Unreachable.
    pub fn write(&mut self, _port: u16, _access: IoAccess, _value: u32) {
        match *self {}
    }

    /// Unreachable.
    pub fn mmio_read(&mut self, _gpa: u64, _size: usize) -> Option<u64> {
        match *self {}
    }

    /// Unreachable.
    pub fn mmio_write<M: NicMemory + ?Sized>(
        &mut self,
        _gpa: u64,
        _size: usize,
        _value: u64,
        _mem: &mut M,
    ) -> bool {
        match *self {}
    }

    /// Unreachable.
    pub fn attach_link(&mut self, _link: Box<dyn LegacyLink>) {
        match *self {}
    }

    /// Unreachable.
    pub fn pump<M: NicMemory + ?Sized>(&mut self, _mem: &mut M) {
        match *self {}
    }

    /// Unreachable.
    #[must_use]
    pub fn card_line(&self) -> String {
        match *self {}
    }

    /// Unreachable.
    #[must_use]
    pub fn irq_asserted(&self) -> bool {
        match *self {}
    }

    /// Unreachable.
    #[must_use]
    pub fn counters(&self) -> LegacyPciCounters {
        match *self {}
    }

    /// Unreachable.
    #[must_use]
    pub fn bus(&self) -> &PciBus {
        match *self {}
    }
}
