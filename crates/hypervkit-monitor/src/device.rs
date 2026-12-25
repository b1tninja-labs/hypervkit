//! The seams the monitor drives devices through: [`Device`] for the accesses of the exit loop, and
//! [`InterruptController`] for the chipset's side of interrupts. The monitor names no chipset type.

use crate::bus::{IoAccess, PortBus};
use hypervkit_whv::{GuestMemory, InterruptControl};
use std::any::Any;
use std::time::Duration;

/// A device behind the exit loop. A device implements the accesses it can be given: the defaults claim nothing.
pub trait Device {
    /// Whether an access to `port` is this device's.
    fn answers_port(&mut self, port: u16) -> bool {
        let _ = port;
        false
    }

    /// Serves an access to a port this device answers: the new `rax`. `bus` is the port bus, which counts accesses and
    /// holds the COM1 transmit path.
    fn access_port(&mut self, port: u16, access: IoAccess, rax: u64, bus: &mut PortBus) -> u64 {
        let _ = (port, access, bus);
        rax
    }

    /// A load of `size` bytes at `gpa`; `None` when this device does not decode it.
    fn load(&mut self, gpa: u64, size: usize, memory: &mut GuestMemory) -> Option<u64> {
        let _ = (gpa, size, memory);
        None
    }

    /// A store of the low `size` bytes of `value` at `gpa`; false when this device does not decode it.
    fn store(&mut self, gpa: u64, size: usize, value: u64, memory: &mut GuestMemory) -> bool {
        let _ = (gpa, size, value, memory);
        false
    }
}

/// Why the platform refused to deliver an interrupt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryError(pub String);

/// Where an interrupt controller sends what it has to deliver.
pub trait InterruptSink {
    /// Asks the platform for one fixed interrupt.
    ///
    /// # Errors
    ///
    /// [`DeliveryError`] when the platform refuses; the interrupt is lost.
    fn fixed(&mut self, control: InterruptControl) -> Result<(), DeliveryError>;
}

/// External interrupts that are injected into processor 0 itself, not sent through the local APIC.
pub trait ExtInt {
    /// The vector waiting to be injected.
    fn peek(&self) -> Option<u8>;
    /// Whether an interrupt-window exit has been asked for and not yet seen.
    fn window_armed(&self) -> bool;
    /// The waiting vector was injected: the controller is acknowledged now.
    fn injected(&mut self);
    /// The processor could not take the waiting vector: it stays the next one, whatever arrives later.
    fn held(&mut self);
    /// The processor could not take it: an interrupt-window exit was asked for.
    fn deferred(&mut self);
    /// The interrupt-window exit came.
    fn window_exit(&mut self);
    /// The processor was cancelled so that the vector can be injected.
    fn stop_requested(&mut self);
    /// An attempt to inject failed.
    fn failed(&mut self, why: &str);
}

/// The chipset: a [`Device`] that also raises interrupts and keeps time.
pub trait InterruptController: Device + Send {
    /// This controller as a device of the exit loop.
    fn as_device(&mut self) -> &mut dyn Device;
    /// This controller, for whoever built it and knows its type.
    fn as_any(&self) -> &dyn Any;
    /// As [`InterruptController::as_any`], mutably.
    fn as_any_mut(&mut self) -> &mut dyn Any;
    /// Runs timers and lines to the clock's time and sends what is due to `out`. A refused request is counted here.
    fn sync(&mut self, out: &mut dyn InterruptSink);
    /// The guest acknowledged a level-triggered interrupt.
    fn eoi(&mut self, vector: u8);
    /// The external-interrupt side, for a controller that has one.
    fn extint(&self) -> Option<&dyn ExtInt>;
    /// As [`InterruptController::extint`], mutably.
    fn extint_mut(&mut self) -> Option<&mut dyn ExtInt>;
    /// Whether `gpa` lies in a page the controller decodes.
    fn claims_mmio(&self, gpa: u64) -> bool;
    /// The clock time at which a timer is next due.
    fn next_due(&self) -> Option<Duration>;
    /// Whether the run needs waits finer than the system timer period.
    fn wants_fine_timer(&self) -> bool;
    /// Whether the guest asked the platform for a reset.
    fn reset_requested(&self) -> bool;
    /// Sets the level of the network card's interrupt line.
    fn set_nic_line(&mut self, level: bool);
    /// Queues bytes for the guest to read on the serial port.
    fn push_serial_input(&mut self, bytes: &[u8]);
    /// How many queued bytes the guest has not yet read.
    fn serial_input_queued(&self) -> usize;
}
