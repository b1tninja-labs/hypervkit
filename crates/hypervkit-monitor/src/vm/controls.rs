//! The handles another thread uses while [`Vm::run`] is running: shut the guest down, feed its console, set the balloon target.

use super::{Ending, Request, WakeReason};
#[cfg(doc)]
use crate::assemble::{Vm, VmConfig};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};

/// A handle for asking the guest to shut down from another thread while [`Vm::run`] is running. Cloneable; the monitor is
/// woken and, as soon as the shutdown channel is negotiated, sends one shutdown request (flags 0, reason 0). Taken from
/// [`Vm::request_shutdown`]. Does nothing for the guest when the VM was not configured with [`VmConfig::shutdown`].
#[derive(Clone)]
pub struct ShutdownControl {
    pub(crate) flag: Arc<AtomicBool>,
    pub(crate) wake: mpsc::Sender<Request>,
}

impl ShutdownControl {
    /// Asks for the shutdown request and wakes the monitor.
    pub fn request(&self) {
        self.flag.store(true, Ordering::Release);
        let _ = self.wake.send(Request::Wake(WakeReason::Input));
    }
}

/// A handle for feeding the console from another thread while [`Vm::run`] is running. Cloneable; the bytes reach the
/// guest as soon as it has receive buffers, and the monitor is woken to deliver them at once rather than at some later
/// poll. Taken from [`Vm::console_input`].
#[derive(Clone)]
pub struct ConsoleInput {
    pub(crate) queue: Arc<Mutex<Vec<u8>>>,
    pub(crate) wake: mpsc::Sender<Request>,
}

impl ConsoleInput {
    /// Queues `bytes` for the console and wakes the monitor. Does nothing for the guest when the VM has no console.
    pub fn push(&self, bytes: &[u8]) {
        if let Ok(mut queue) = self.queue.lock() {
            queue.extend_from_slice(bytes);
        }
        let _ = self.wake.send(Request::Wake(WakeReason::Input));
    }

    /// The monitor recomputes how long to wait. No servicing pass is made.
    #[cfg(test)]
    pub(crate) fn recompute(&self) {
        let _ = self.wake.send(Request::Recompute);
    }
}

/// A handle for feeding the guest's serial port (the legacy COM1's receiver, so only with [`VmConfig::legacy_irq`]) from
/// another thread while [`Vm::run`] is running. Cloneable. Each push wakes the monitor, which moves the bytes into the UART's
/// receive queue and then raises IRQ 4 as the guest's interrupt enables ask. A byte that does not fit the UART's queue is
/// dropped and counted there (the run report says so when the count is not zero). Taken from [`Vm::serial_input`].
#[derive(Clone)]
pub struct SerialInput {
    pub(crate) queue: Arc<Mutex<Vec<u8>>>,
    pub(crate) backlog: Arc<AtomicUsize>,
    pub(crate) wake: mpsc::Sender<Request>,
}

impl SerialInput {
    /// Queues `bytes` for COM1 and wakes the monitor. An empty slice only wakes it, which also refreshes
    /// [`SerialInput::pending`]. Does nothing for the guest when the VM has no legacy devices.
    pub fn push(&self, bytes: &[u8]) {
        if let Ok(mut queue) = self.queue.lock() {
            queue.extend_from_slice(bytes);
        }
        let _ = self.wake.send(Request::Wake(WakeReason::Input));
    }

    /// Ends the run: [`Vm::run`] returns with [`Ending::HostStopped`] after stopping the processors. The guest is not told.
    pub fn stop_run(&self) {
        let _ = self.wake.send(Request::Finished(Ending::HostStopped));
    }

    /// Bytes pushed that the guest has not yet taken: those the monitor has not moved plus those that waited in the UART's
    /// queue behind its receiver at the last servicing pass. A producer that can wait uses this to hold back.
    #[must_use]
    pub fn pending(&self) -> usize {
        let queued = self.queue.lock().map_or(0, |q| q.len());
        queued.saturating_add(self.backlog.load(Ordering::Acquire))
    }
}

/// A handle for setting the balloon target from another thread while [`Vm::run`] is running. Cloneable; the monitor is
/// woken, sets the target and raises the balloon's configuration-change interrupt at once. Taken from
/// [`Vm::balloon_control`].
#[derive(Clone)]
pub struct BalloonControl {
    pub(crate) target: Arc<Mutex<Option<u32>>>,
    pub(crate) wake: mpsc::Sender<Request>,
}

impl BalloonControl {
    /// Asks the guest for `pages` pages (4 KiB units) in the balloon. Does nothing for the guest when the VM has no
    /// balloon.
    pub fn set_target_pages(&self, pages: u32) {
        if let Ok(mut target) = self.target.lock() {
            *target = Some(pages);
        }
        let _ = self.wake.send(Request::Wake(WakeReason::Input));
    }
}
