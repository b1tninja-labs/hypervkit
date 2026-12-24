//! [`Hypervisor`]: the seam between the monitor and the partition.

use hypervkit_whv::{
    HResult, InterruptControl, Partition, RegisterValue, Run, TranslateFlags, Translation,
};

/// What the monitor needs from the hypervisor. [`Partition`] is the real one; the tests use a scripted fake, which is
/// how the threading and the routing are tested without a partition.
pub(crate) trait Hypervisor: Sync {
    /// Runs processor `vp` until it exits or is cancelled.
    fn run_once(&self, vp: u32) -> Result<Run, HResult>;
    /// Cancels the run of processor `vp`.
    fn cancel(&self, vp: u32);
    fn set_registers(&self, vp: u32, registers: &[(u32, RegisterValue)]) -> Result<(), HResult>;
    fn post_synic_message(&self, vp: u32, sint: u32, message: &[u8]) -> Result<(), HResult>;
    fn signal_synic_event(&self, vp: u32, sint: u8, flag: u16) -> Result<bool, HResult>;
    /// Reads registers of processor `vp`. The scripted test hypervisor has none.
    fn get_registers(&self, _vp: u32, _names: &[u32]) -> Result<Vec<RegisterValue>, HResult> {
        Err(HResult(-1))
    }
    /// Translates guest-virtual `gva` through the page tables of processor `vp`. The scripted test hypervisor has none.
    fn translate_gva(
        &self,
        _vp: u32,
        _gva: u64,
        _flags: TranslateFlags,
    ) -> Result<Translation, HResult> {
        Err(HResult(-1))
    }
    /// Asks the platform to deliver an interrupt. The scripted test hypervisor has none.
    fn request_interrupt(&self, _control: InterruptControl) -> Result<(), HResult> {
        Err(HResult(-1))
    }
}

impl Hypervisor for Partition {
    fn run_once(&self, vp: u32) -> Result<Run, HResult> {
        Partition::run_once(self, vp)
    }

    fn cancel(&self, vp: u32) {
        self.canceller().cancel(vp);
    }

    fn set_registers(&self, vp: u32, registers: &[(u32, RegisterValue)]) -> Result<(), HResult> {
        Partition::set_registers(self, vp, registers)
    }

    fn post_synic_message(&self, vp: u32, sint: u32, message: &[u8]) -> Result<(), HResult> {
        Partition::post_synic_message(self, vp, sint, message)
    }

    fn signal_synic_event(&self, vp: u32, sint: u8, flag: u16) -> Result<bool, HResult> {
        Partition::signal_synic_event(self, vp, sint, flag)
    }

    fn get_registers(&self, vp: u32, names: &[u32]) -> Result<Vec<RegisterValue>, HResult> {
        Partition::get_registers(self, vp, names)
    }

    fn translate_gva(
        &self,
        vp: u32,
        gva: u64,
        flags: TranslateFlags,
    ) -> Result<Translation, HResult> {
        Partition::translate_gva(self, vp, gva, flags)
    }

    fn request_interrupt(&self, control: InterruptControl) -> Result<(), HResult> {
        Partition::request_interrupt(self, control)
    }
}
